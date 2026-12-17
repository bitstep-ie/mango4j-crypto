package ie.bitstep.mango.crypto;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeType;
import com.fasterxml.jackson.databind.node.ObjectNode;
import ie.bitstep.mango.crypto.annotations.Encrypt;
import ie.bitstep.mango.crypto.annotations.EncryptedData;
import ie.bitstep.mango.crypto.annotations.Hmac;
import ie.bitstep.mango.crypto.core.domain.CiphertextContainer;
import ie.bitstep.mango.crypto.core.domain.CryptoKey;
import ie.bitstep.mango.crypto.core.domain.HmacHolder;
import ie.bitstep.mango.crypto.core.encryption.EncryptionService;
import ie.bitstep.mango.crypto.core.encryption.EncryptionServiceDelegate;
import ie.bitstep.mango.crypto.core.exceptions.ActiveEncryptionKeyNotFoundException;
import ie.bitstep.mango.crypto.core.exceptions.NonTransientCryptoException;
import ie.bitstep.mango.crypto.core.exceptions.TransientCryptoException;
import ie.bitstep.mango.crypto.core.factories.ConfigurableObjectMapperFactory;
import ie.bitstep.mango.crypto.core.factories.ObjectMapperFactory;
import ie.bitstep.mango.crypto.core.formatters.CiphertextFormatter;
import ie.bitstep.mango.crypto.core.providers.CryptoKeyProvider;
import ie.bitstep.mango.crypto.hmac.HmacStrategy;
import ie.bitstep.mango.utils.thread.NamedScheduledExecutorBuilder;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

import static java.lang.String.valueOf;
import static java.lang.System.Logger.Level.ERROR;
import static java.lang.System.Logger.Level.TRACE;

/**
 * Applications that use Entities annotated with the mango4j-crypto annotations (
 * {@link Encrypt @Encrypt},
 * {@link Hmac @Hmac} and
 * {@link EncryptedData @EncryptedData}) can use the methods in this class to perform
 * their cryptographic operations instead of calling {@link EncryptionService} directly.
 * Your annotated entities must first be registered by passing them to the
 * {@link AnnotatedEntityManager#AnnotatedEntityManager(Collection, HmacStrategyHelper)} on application startup
 * for this class to work.
 */
public class CryptoShield {
	private final System.Logger logger = System.getLogger(CryptoShield.class.getName());
	protected final ObjectMapper objectMapper;
	protected final AnnotatedEntityManager annotatedEntityManager;
	protected final CiphertextFormatter ciphertextFormatter;
	protected final ScheduledExecutorService scheduler;
	private final CryptoKeyProvider cryptoKeyProvider;
	private final EncryptionService encryptionService;
	private final CryptoShieldDelegate cryptoShieldDelegate;
	private final RetryConfiguration retryConfiguration;
	private final ThreadLocal<Boolean> executingRetryCommand = ThreadLocal.withInitial(() -> false);

	private static final String A_S_ERROR_OCCURRED_TRYING_TO_GET_THE_VALUE_OF_FIELD_S_ON_TYPE_S = "A %s error occurred trying to get the value of field: %s on type: %s";

	public static class Builder {
		private Collection<Class<?>> annotatedEntities;
		private ObjectMapperFactory objectMapperFactory;
		private CryptoKeyProvider cryptoKeyProvider;
		private List<EncryptionServiceDelegate> encryptionServiceDelegates;
		private RetryConfiguration retryConfiguration;

		/**
		 * Mandatory
		 *
		 * @param annotatedEntities list of entities (with {@link Encrypt}, {@link Hmac} fields) that will be processed
		 *                          by this library.
		 * @return this builder.
		 */
		public Builder withAnnotatedEntities(Collection<Class<?>> annotatedEntities) {
			this.annotatedEntities = annotatedEntities;
			return this;
		}

		/**
		 * Optional: If this builder method isn't used then we default to {@link ConfigurableObjectMapperFactory}.
		 *
		 * @param objectMapperFactory Implementation of {@link ObjectMapperFactory} that the application wants the
		 *                            library to use.
		 * @return this builder.
		 */
		public Builder withObjectMapperFactory(ObjectMapperFactory objectMapperFactory) {
			this.objectMapperFactory = objectMapperFactory;
			return this;
		}

		/**
		 * Mandatory
		 *
		 * @param cryptoKeyProvider The implementation of {@link CryptoKeyProvider} to use.
		 * @return this builder.
		 */
		public Builder withCryptoKeyProvider(CryptoKeyProvider cryptoKeyProvider) {
			this.cryptoKeyProvider = cryptoKeyProvider;
			return this;
		}

		/**
		 * Mandatory
		 *
		 * @param encryptionServiceDelegates The list of {@link EncryptionServiceDelegate EncryptionServiceDelegates}
		 *                                   that you want the library to support at runtime.
		 * @return this builder.
		 */
		public Builder withEncryptionServiceDelegates(List<EncryptionServiceDelegate> encryptionServiceDelegates) {
			this.encryptionServiceDelegates = encryptionServiceDelegates;
			return this;
		}

		/**
		 * Optional: Supply an instance of {@link RetryConfiguration} if you need the encrypt/decrypt operations to be
		 * retried after {@link TransientCryptoException} failures.
		 *
		 * @param retryConfiguration The configured retry configuration to use.
		 * @return this builder.
		 */
		public Builder withRetryConfiguration(RetryConfiguration retryConfiguration) {
			this.retryConfiguration = retryConfiguration;
			return this;
		}

		public CryptoShield build() {
			return new CryptoShield(
					annotatedEntities,
					objectMapperFactory,
					cryptoKeyProvider,
					encryptionServiceDelegates,
					retryConfiguration
			);
		}
	}

	public CryptoShield(Collection<Class<?>> annotatedEntities,
						ObjectMapperFactory objectMapperFactory,
						CryptoKeyProvider cryptoKeyProvider,
						List<EncryptionServiceDelegate> encryptionServiceDelegates,
						RetryConfiguration retryConfiguration) {
		if (objectMapperFactory == null) {
			objectMapperFactory = new ConfigurableObjectMapperFactory();
		}
		this.objectMapper = objectMapperFactory.objectMapper();
		this.ciphertextFormatter = new CiphertextFormatter(cryptoKeyProvider, objectMapperFactory);
		this.cryptoKeyProvider = cryptoKeyProvider;
		this.encryptionService = new EncryptionService(encryptionServiceDelegates, this.ciphertextFormatter, objectMapperFactory);
		this.annotatedEntityManager = new AnnotatedEntityManager(annotatedEntities, new HmacStrategyHelper(encryptionService, cryptoKeyProvider));
		this.retryConfiguration = retryConfiguration;

		if (this.retryConfiguration != null) {
			this.scheduler =
					NamedScheduledExecutorBuilder.builder()
							.poolSize(retryConfiguration.poolSize())
							.threadNamePrefix("crypto-retry-task")
							.uncaughtExceptionHandler((t, e) ->
									// log or handle uncaught exceptions
									logger.log(ERROR, "Uncaught in {0}: {1}", t.getName(), e)
							)
							.removeOnCancelPolicy(true)
							.build();
		} else {
			this.scheduler = null;
		}

		this.cryptoShieldDelegate = new CryptoShieldDelegate() {

			@Override
			public Optional<HmacStrategy> getHmacStrategy(Object entity) {
				return annotatedEntityManager.getHmacStrategy(entity.getClass());
			}

			@Override
			public CryptoKey getCurrentEncryptionKey() {
				return cryptoKeyProvider.getCurrentEncryptionKey();
			}

			@Override
			public CryptoKey getCurrentEncryptionKey(String keySelector) {
				if (keySelector.isEmpty()) {
					return getCurrentEncryptionKey();
				}
				return cryptoKeyProvider.getCurrentEncryptionKey(keySelector);
			}
		};
	}

	/**
	 * This method will encrypt/HMAC all (annotated) fields in your entity and set the corresponding
	 * {@link EncryptedData EncryptedData} and HMAC fields
	 * with the resulting values. The original (transient) fields marked with
	 * {@link Encrypt Encrypt} and
	 * {@link Hmac} will not be modified.
	 *
	 * @param entity Your annotated (and registered) entity
	 */
	public void encrypt(Object entity) {
		// Do NOT add another line to this public method unless you know what you're doing!!!
		encrypt(entity, cryptoShieldDelegate);
	}

	/**
	 * Method to support common serialization functions (usually save functions) which cause the
	 * {@link Encrypt @Encrypt} and
	 * {@link Hmac @Hmac} source fields to be set to null (because they're transient).
	 * e.g. when calling save on an entity using JPA supporting frameworks like hibernate,
	 * in certain cases the framework might set all transient fields to null and may also return an entity object which is not the same as
	 * the original object. Either way after calling save(), all the transient values will be null. If you're going to call
	 * these types of save() functions using Springboot JPA, hibernate or some equivalent serialization function on an entity after encryption,
	 * but you need to continue working with the original source values after that function is called
	 * then use this method instead of the default {@link CryptoShield#encrypt(Object)} and pass in the save() function that
	 * needs to be called. This library will call your save function and return you the object that gets returned from
	 * that function but with all the transient source fields explicitly reset to their original values. So you can continue to work
	 * with them in your code. This will save you having to immediately call decrypt() on a saved entity after calling save() type
	 * functions which have these effects, and thus avoid an unnecessary and wasteful cryptographic operation. For Example:
	 * <pre>
	 *     MyEntity mySavedEntity = encryptAndSerialize(originalEntity, (originalEntity) -> jpaRepository.save(originalEntity));
	 * </pre>
	 *
	 * @param entity                entity which you need to be encrypted and then used to call the serializationFunction
	 * @param serializationFunction The function you want to call after encryption (probably some save() function)
	 * @return the result of your serializationFunction with all transient source fields explicitly reset to their original values
	 * before your serializationFunction was called.
	 */
	public <T> T encryptAndSerialize(T entity, UnaryOperator<T> serializationFunction) {
		Map<Field, Object> originalValues = new HashMap<>();
		annotatedEntityManager.getAllConfidentialFields(entity.getClass()).forEach(sourceField -> {
			try {
				originalValues.put(sourceField, sourceField.get(entity));
			} catch (Exception e) {
				throw new NonTransientCryptoException(
						String.format(A_S_ERROR_OCCURRED_TRYING_TO_GET_THE_VALUE_OF_FIELD_S_ON_TYPE_S, e.getClass().getSimpleName(), sourceField.getName(), entity.getClass().getSimpleName()),
						e
				);
			}
		});
		encrypt(entity, cryptoShieldDelegate);

		T serializedEntity = serializationFunction.apply(entity);
		resetSourceValues(serializedEntity, originalValues);
		return serializedEntity;
	}

	private <T> void resetSourceValues(T serializedEntity, Map<Field, Object> originalValues) {
		if (serializedEntity == null) {
			throw new NonTransientCryptoException("The supplied serialization function returned a null entity, so cannot reset source fields");
		}

		originalValues.forEach((sourceField, originalValue) -> {
			try {
				sourceField.set(serializedEntity, originalValue); // NOSONAR - java:S3011: This library revolves around reflection to set fields
			} catch (Exception e) {
				throw new NonTransientCryptoException(String.format("A %s error occurred trying to reset the original value of field: %s on type: %s", e.getClass().getSimpleName(), sourceField.getName(), sourceField.getDeclaringClass().getSimpleName()),
						e);
			}
		});
	}

	/**
	 * This overloaded method only exists because the rekey job will use different keys for encryption,
	 * so we allow it to pass in its own {@link CryptoShieldDelegate} here instead of calling the normal public
	 * {@link CryptoShield#encrypt(Object)} method.
	 *
	 * @param entity               Your annotated (and registered) entity
	 * @param cryptoShieldDelegate implementation of {@link CryptoShieldDelegate}
	 */
	void encrypt(Object entity, CryptoShieldDelegate cryptoShieldDelegate) {
		encrypt(entity, cryptoShieldDelegate, new RetryBudget());
	}

	private void encrypt(Object entity, CryptoShieldDelegate cryptoShieldDelegate, RetryBudget retryBudget) {
		if (entity == null) {
			return;
		}

		// recursive block just in case a collection/array was passed
		if (entity instanceof Collection<?> collection) {
			collection.forEach(e -> encrypt(e, cryptoShieldDelegate, retryBudget));
		} else if (entity.getClass().isArray()) {
			if (!Object.class.isAssignableFrom(entity.getClass().getComponentType())) {
				throw new NonTransientCryptoException(String.format("encrypt() method doesn't support arrays of primitive types (%s)", entity.getClass().componentType()));
			}
			Arrays.stream((Object[]) entity).forEach(e -> encrypt(e, cryptoShieldDelegate, retryBudget));
		}

		if (retryConfiguration == null) {
			doEncrypt(entity, cryptoShieldDelegate, retryBudget);
		} else {
			retryableCommand(() -> doEncrypt(entity, cryptoShieldDelegate, retryBudget), retryBudget);
		}
	}

	/**
	 * Executes an entity's cryptographic operation and retries it after transient failures.
	 * This method is called only when a {@link RetryConfiguration} is present. The first
	 * execution of each command is immediate; only subsequent executions consume a retry
	 * and wait for a backoff delay.
	 *
	 * <p><strong>Shared retry budget:</strong> The top-level encrypt or decrypt call creates
	 * one {@code retryBudget} and passes it through the operation, including its cascaded
	 * entities and top-level collection or array elements. The budget permits at most
	 * {@link RetryConfiguration#maxAttempts() maxAttempts} minus one retries in total,
	 * not that many retries per entity. Each entity's first execution is free, even if an
	 * earlier entity has exhausted the budget. For example, with {@code maxAttempts = 3},
	 * if one child succeeds after two retries, a later child can still run once, but its
	 * first transient failure will be propagated without another retry. Separate top-level
	 * calls have separate budgets.</p>
	 *
	 * <p>A retry reruns the command that failed, rather than automatically restarting the
	 * whole top-level operation. A command may itself include cascade traversal, however,
	 * so retrying it can repeat work it completed before the failure. Once an exhausted
	 * transient failure leaves a child, the cascade traversal wraps it in a
	 * {@link NonTransientCryptoException}; that wrapper prevents the parent from retrying it.</p>
	 *
	 * <p><strong>Backoff:</strong> The budget also tracks the previous retry delay across
	 * entities. After each retryable failure, the next delay is the configured base delay
	 * in milliseconds plus the previous delay multiplied by the configured multiplier.
	 * The product is truncated to whole milliseconds, and the initial previous delay is
	 * zero. For example, a 100 ms base and multiplier of 2 produce delays of 100, 300,
	 * and 700 ms, even if those retries occur in different children. A new command's
	 * first execution does not wait for the preceding command's delay.</p>
	 *
	 * <p><strong>Execution and deadlock avoidance:</strong> For a command entered outside
	 * a retry task, each attempt is scheduled on the retry executor and the calling thread
	 * waits for its result. Cascaded commands entered on that worker execute inline instead.
	 * Submitting a child to the same bounded executor and waiting for it could deadlock if
	 * every worker were already waiting for a child. Inline retries sleep on the worker for
	 * their backoff, so that worker is unavailable for other tasks during the delay. The
	 * thread-local marker is removed when the scheduled command finishes, including on failure.</p>
	 *
	 * <p><strong>Failures and interruption:</strong> Only {@link TransientCryptoException}
	 * consumes the retry budget. Non-transient crypto failures are propagated without retry;
	 * other exceptions from the command or scheduler are wrapped in a
	 * {@link NonTransientCryptoException} without retry. An {@link Error} thrown inline is allowed to
	 * propagate to the scheduled task, whose failure is then wrapped when retrieved.
	 * An interrupted wait or inline backoff restores the interrupted thread's flag and raises a
	 * {@code NonTransientCryptoException}.
	 * Interrupting a caller waiting for a scheduled task does not cancel that task, which may
	 * therefore continue executing.</p>
	 *
	 * @param command the cryptographic operation to run
	 * @param retryBudget the budget shared by the entire operation
	 * @throws TransientCryptoException if a transient failure occurs after the retry budget is exhausted
	 * @throws NonTransientCryptoException if interrupted or the operation fails non-transiently
	 */
	private void retryableCommand(Runnable command, RetryBudget retryBudget) {
		long backoffDelayInMilliseconds = 0;
		while (true) {
			try {
				executeRetryAttempt(command, backoffDelayInMilliseconds);
				break;
			} catch (InterruptedException interruptedException) {
				Thread.currentThread().interrupt();
				throw new NonTransientCryptoException("Thread was interrupted during retry backoff sleep", interruptedException);
			} catch (TransientCryptoException cause) {
				backoffDelayInMilliseconds = retryBudget.nextDelay(cause);
			} catch (NonTransientCryptoException cause) {
				throw cause;
			} catch (ExecutionException ex) {
				backoffDelayInMilliseconds = handleRetryExecutionFailure(ex, retryBudget);
			} catch (Exception ex) {
				throw new NonTransientCryptoException("An error occurred during retry attempt", ex);
			}
		}
	}

	private void executeRetryAttempt(Runnable command, long delayInMilliseconds) throws InterruptedException, ExecutionException {
		if (Boolean.TRUE.equals(executingRetryCommand.get())) {
			TimeUnit.MILLISECONDS.sleep(delayInMilliseconds);
			command.run();
		} else {
			ScheduledFuture<?> future = scheduler.schedule(() -> {
				executingRetryCommand.set(true);
				try {
					command.run();
				} finally {
					executingRetryCommand.remove();
				}
			}, delayInMilliseconds, TimeUnit.MILLISECONDS);
			future.get();
		}
	}

	private long handleRetryExecutionFailure(ExecutionException exception, RetryBudget retryBudget) {
		if (exception.getCause() instanceof TransientCryptoException cause) {
			return retryBudget.nextDelay(cause);
		}
		if (exception.getCause() instanceof NonTransientCryptoException cause) {
			throw cause;
		}
		throw new NonTransientCryptoException("An error occurred during retry attempt", exception.getCause());
	}

	private final class RetryBudget {
		private int retries;
		private long delayInMilliseconds;

		private long nextDelay(TransientCryptoException cause) {
			if (retries >= retryConfiguration.maxAttempts() - 1) {
				throw cause;
			}
			++retries;
			delayInMilliseconds = retryConfiguration.backoffDelay().toMillis()
					+ (long) (delayInMilliseconds * retryConfiguration.backOffMultiplier());
			return delayInMilliseconds;
		}
	}

	private void doEncrypt(Object entity, CryptoShieldDelegate cryptoShieldDelegate, RetryBudget retryBudget) {
		setHmacFields(entity, cryptoShieldDelegate);
		setEncryptedDataField(entity, cryptoShieldDelegate);
		setCascadedFields(entity, cryptoShieldDelegate, retryBudget);
	}

	private void setCascadedFields(Object entity, CryptoShieldDelegate cryptoShieldDelegate, RetryBudget retryBudget) {
		annotatedEntityManager.getFieldsToCascadeEncrypt(entity.getClass())
				.forEach(cascadedField -> {
					try {
						if (isProcessableCollection(entity, cascadedField)) {
							((Collection<?>) cascadedField.get(entity)).forEach(cascadedEntity -> encrypt(cascadedEntity, cryptoShieldDelegate, retryBudget));
						} else {
							encrypt(cascadedField.get(entity), cryptoShieldDelegate, retryBudget);
						}
					} catch (Exception e) {
						throw new NonTransientCryptoException(String.format("An error occurred trying to get the value of field '%s' on entity '%s'", cascadedField.getName(), entity.getClass().getSimpleName()), e);
					}
				});
	}

	/**
	 * Returns an iterator over the current HMAC keys in the order specified by the provided {@link CryptoKeyRange}.
	 * This method is useful for applications that need to iterate over the current HMAC keys in a specific order
	 * (specified by the {@link CryptoKeyRange}), and use each one to generate a HMAC one at a time using the
	 * {@link CryptoShield#generateHmacs(CryptoKey, Map)} and {@link CryptoShield#generateHmac(CryptoKey, String, String)}
	 * methods.
	 *
	 * @param cryptoKeyRange The range specifying the order of iteration (increasing from oldest or decreasing from newest)
	 * @return An iterator over the current HMAC keys
	 */
	public Iterator<CryptoKey> generateHmacIterator(CryptoKeyRange cryptoKeyRange) {
		return new CryptoKeyIterator(cryptoKeyProvider.getCurrentHmacKeys(), cryptoKeyRange);
	}

	/**
	 * deafult method to generate HMACs for a given source value using all current HMAC keys. This method is useful
	 * for applications that need to generate HMACs for values outside the context of an annotated entity,
	 * usually for search operations. This method will use a null hmacAlias for the HMAC.
	 *
	 * @param sourceValue The source value for which to generate HMACs
	 * @return A collection of {@link HmacHolder} objects containing the resulting HMACs
	 */
	public Collection<HmacHolder> generateHmacs(String sourceValue) {
		return generateHmacs(sourceValue, null);
	}

	/**
	 * Method to generate HMACs for a given source value using all current HMAC keys. This method is useful
	 * for applications that need to generate a HMAC for a value outside the context of an annotated entity,
	 * usually for search operations.
	 *
	 * @param sourceValue The source value to HMAC
	 * @param hmacAlias   An optional hmacAlias/alias for the HMAC (can be null)
	 * @return A collection of {@link HmacHolder} objects containing the resulting HMACs
	 */
	public Collection<HmacHolder> generateHmacs(String sourceValue, String hmacAlias) {
		Map<String, String> map = new HashMap<>();
		map.put(hmacAlias, sourceValue);
		return generateHmacs(map);
	}

	/**
	 * Generates HMACs for a given map of hmacAlias to source value pairs using all current HMAC keys. This method is useful
	 * for applications that need to generate HMACs for values outside the context of an annotated entity,
	 * usually for search operations. The resulting HMACs will be calculated with all possible HMAC keys and
	 * returned as a collection of {@link HmacHolder} objects, (1 HMAC per key per hmacAliasToSourceValuePair pair).
	 * <p>
	 * i.e. if an application needed to search for an entity using 2 of that entity's fields that are HMACed, and there
	 * are 3 current HMAC keys, then this method would return 6 {@link HmacHolder HmacHolders}.
	 * </p>
	 * <b>Note:</b> Since this method ultimately streams several calls (in series - 1 for each key) to encryptionService.hmac().
	 * Revisit this method if multithreading is needed or if we want to just end up calling encryptionService.hmac() once.
	 *
	 * @param hmacAliasToSourceValuePairs A map of hmacAlias to source value pairs for which HMACs need to be generated
	 * @return A collection of {@link HmacHolder} objects containing the resulting HMACs, calculated with all possible HMAC keys
	 */
	public Collection<HmacHolder> generateHmacs(Map<String, String> hmacAliasToSourceValuePairs) {
		return cryptoKeyProvider.getCurrentHmacKeys().stream()
				.flatMap(cryptoKey -> generateHmacs(cryptoKey, hmacAliasToSourceValuePairs).stream())
				.toList();
	}

	/**
	 * Method to generate HMACs for a given source value using the specified HMAC key. This method is useful
	 * for applications that need to generate a HMAC for a value outside the context of an annotated entity,
	 * usually for search operations.
	 *
	 * @param sourceValue The source value to HMAC
	 * @param hmacAlias   An optional hmacAlias/alias for the HMAC (can be null)
	 * @return A collection of {@link HmacHolder} objects containing the resulting HMACs
	 */
	public HmacHolder generateHmac(CryptoKey hmacKey, String sourceValue, String hmacAlias) {
		Map<String, String> map = new HashMap<>();
		map.put(hmacAlias, sourceValue);
		return generateHmacs(hmacKey, map).iterator().next();
	}

	/**
	 * Generates HMACs for a given map of hmacAlias to source value pairs using the specified HMAC key. This method is useful
	 * for applications that need to generate HMACs for values outside the context of an annotated entity,
	 * usually for search operations.
	 *
	 * @param hmacAliasToSourceValuePairs A map of hmacAlias to source value pairs for which HMACs need to be generated
	 * @return A collection of {@link HmacHolder} objects containing the resulting HMACs, calculated with all possible HMAC keys
	 */
	public Collection<HmacHolder> generateHmacs(CryptoKey hmacKey, Map<String, String> hmacAliasToSourceValuePairs) {
		if (hmacAliasToSourceValuePairs == null) {
			throw new NonTransientCryptoException("Cannot generate HMACs for a null hmacAliasToSourceValuePairs map");
		}
		List<HmacHolder> hmacHolders = hmacAliasToSourceValuePairs.entrySet().stream()
				.map(entry -> new HmacHolder(hmacKey, entry.getValue(), entry.getKey()))
				.collect(Collectors.toCollection(ArrayList::new));
		encryptionService.hmac(hmacHolders);
		return hmacHolders;
	}

	private void setHmacFields(Object entity, CryptoShieldDelegate cryptoShieldDelegate) {
		cryptoShieldDelegate.getHmacStrategy(entity)
				.ifPresent(hmacStrategy -> hmacStrategy.hmac(entity));
	}

	public AnnotatedEntityManager getAnnotatedEntityManager() {
		return annotatedEntityManager;
	}

	private void setEncryptedDataField(Object entity, CryptoShieldDelegate cryptoShieldDelegate) {
		List<CipherGroup> cipherGroups = annotatedEntityManager.getCipherGroups(entity.getClass());
		if (cipherGroups.isEmpty()) {
			// maybe this entity only has HMACs
			return;
		}

		cipherGroups.forEach(cipherGroup -> {
			ObjectNode rootNode = convertToJson(entity, cipherGroup.sourceFields());
			try {
				String keySelector = cipherGroup.targetField().getAnnotation(EncryptedData.class).keySelector();
				CryptoKey currentCipherGroupEncryptionKey = cryptoShieldDelegate.getCurrentEncryptionKey(keySelector);
				if (currentCipherGroupEncryptionKey == null && cryptoShieldDelegate != this.cryptoShieldDelegate) {
					logger.log(TRACE, "No active encryption key found for key selector ''{0}'' during a rekey, so this cipher group does not need rekeying", keySelector);
					return;
				} else if (currentCipherGroupEncryptionKey == null) {
					throw new ActiveEncryptionKeyNotFoundException();
				}

				String finalCipherText = null;
				if (!rootNode.isEmpty()) {
					finalCipherText = ciphertextFormatter.format(doEncrypt(rootNode, currentCipherGroupEncryptionKey));
				}
				// Always set the target field to the finalCipherText, even if it's null, because we want to clear out any existing ciphertext if all source fields are null.
				cipherGroup.targetField().set(entity, finalCipherText); // NOSONAR - we set accessible to true on startup
				Field encryptionKeyIdField = cipherGroup.keyIdField();
				if (encryptionKeyIdField != null) {
					encryptionKeyIdField.set(entity, currentCipherGroupEncryptionKey.getId()); // NOSONAR - we set accessible to true on startup
				}
			} catch (TransientCryptoException | NonTransientCryptoException e) {
				throw e;
			} catch (Exception e) {
				throw new NonTransientCryptoException(String.format("An error occurred trying to create the ciphertext:%s", e.getClass()), e);
			}
		});
	}

	private ObjectNode convertToJson(Object entity, List<Field> encryptedFields) {
		ObjectNode rootNode = objectMapper.createObjectNode();
		encryptedFields.forEach(sourceField -> {
			try {
				Object sourceFieldValue = sourceField.get(entity);
				if (sourceFieldValue != null) {
					JsonNode fieldValue = objectMapper.convertValue(sourceFieldValue, JsonNode.class);
					if (fieldValue != null && fieldValue.getNodeType() != JsonNodeType.NULL
							&& fieldValue.getNodeType() != JsonNodeType.MISSING) {
						rootNode.set(sourceField.getName(), fieldValue);
					}
				}
			} catch (Exception e) {
				throw new NonTransientCryptoException(String.format(A_S_ERROR_OCCURRED_TRYING_TO_GET_THE_VALUE_OF_FIELD_S_ON_TYPE_S, e.getClass().getSimpleName(), sourceField.getName(), entity.getClass().getSimpleName()), e);
			}
		});
		return rootNode;
	}

	private CiphertextContainer doEncrypt(ObjectNode rootNode, CryptoKey encryptionKey) throws JsonProcessingException {
		return encryptionService.encrypt(encryptionKey, objectMapper.writeValueAsString(rootNode));
	}

	/**
	 * Decrypts and resets all fields annotated with
	 * {@link Encrypt Encrypt}
	 * {@link Hmac Hmac} in your entity to their original values
	 *
	 * @param entity Your annotated entity which has previously been encrypted.
	 */
	public void decrypt(Object entity) {
		decrypt(entity, new RetryBudget());
	}

	private void decrypt(Object entity, RetryBudget retryBudget) {
		if (entity == null) {
			return;
		}

		if (entity instanceof Collection<?> collection) {
			collection.forEach(element -> decrypt(element, retryBudget));
		} else {
			if (retryConfiguration == null) {
				doDecrypt(entity, retryBudget);
			} else {
				retryableCommand(() -> doDecrypt(entity, retryBudget), retryBudget);
			}
		}

	}

	private void doDecrypt(Object entity, RetryBudget retryBudget) {
		resetFieldsFromEncryptedData(entity);
		resetCascadedFieldsFromEncryptedData(entity, retryBudget);
	}

	private void resetCascadedFieldsFromEncryptedData(Object entity, RetryBudget retryBudget) {
		annotatedEntityManager.getFieldsToCascadeEncrypt(entity.getClass())
				.forEach(cascadedField -> {
					try {
						if (isProcessableCollection(entity, cascadedField)) {
							((Collection<?>) cascadedField.get(entity)).forEach(element -> decrypt(element, retryBudget));
						} else {
							decrypt(cascadedField.get(entity), retryBudget);
						}
					} catch (Exception e) {
						throw new NonTransientCryptoException(String.format(A_S_ERROR_OCCURRED_TRYING_TO_GET_THE_VALUE_OF_FIELD_S_ON_TYPE_S, e.getClass().getSimpleName(), cascadedField.getName(), entity.getClass().getSimpleName()), e);
					}
				});
	}

	private static boolean isProcessableCollection(Object entity, Field cascadedField) throws IllegalAccessException {
		return Collection.class.isAssignableFrom(cascadedField.getType()) &&
				cascadedField.get(entity) != null;
	}

	@SuppressWarnings({"java:S2209"})
	// Sonar bug: incorrectly flags line as java:S2209. Thinks it's a static reference, no idea why.
	private void resetFieldsFromEncryptedData(Object entity) {
		try {
			List<CipherGroup> cipherGroups = annotatedEntityManager.getCipherGroups(entity.getClass());
			if (cipherGroups.isEmpty()) {
				// maybe this entity only has HMACs - revisit: should we throw an exception here to warn
				// app that decrypt was called on an object that can't be decrypted?
				return;
			}
			for (CipherGroup cipherGroup : cipherGroups) {
				Object encryptedData = cipherGroup.targetField().get(entity);
				if (encryptedData == null) {
					continue;
				}

				String finalCiphertext = valueOf(encryptedData);
				JsonNode decryptedJsonNode = objectMapper.readTree(encryptionService.decrypt(finalCiphertext));
				for (Field field : cipherGroup.sourceFields()) {
					JsonNode fieldValue = decryptedJsonNode.get(field.getName());
					field.set(entity, objectMapper.treeToValue(fieldValue, field.getType())); // NOSONAR
				}
			}
		} catch (TransientCryptoException e) {
			throw e;
		} catch (Exception e) {
			throw new NonTransientCryptoException(String.format("An error occurred trying to decrypt the ciphertext:%s", e.getClass()), e);
		}
	}

	public CryptoKeyProvider getCryptoKeyProvider() {
		return cryptoKeyProvider;
	}
}