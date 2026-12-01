package ie.bitstep.mango.crypto.hmac;

import ie.bitstep.mango.crypto.HmacStrategyHelper;
import ie.bitstep.mango.crypto.annotations.Hmac;
import ie.bitstep.mango.crypto.annotations.UniqueGroup;
import ie.bitstep.mango.crypto.core.domain.CryptoKey;
import ie.bitstep.mango.crypto.core.domain.HmacHolder;
import ie.bitstep.mango.crypto.core.exceptions.NoHmacKeysFoundException;
import ie.bitstep.mango.crypto.core.exceptions.NonTransientCryptoException;
import ie.bitstep.mango.crypto.domain.CryptoShieldHmacHolder;
import ie.bitstep.mango.crypto.domain.Lookup;
import ie.bitstep.mango.crypto.domain.Unique;
import ie.bitstep.mango.crypto.exceptions.HmacTokenizerInstantiationException;
import ie.bitstep.mango.crypto.exceptions.InvalidUniqueGroupDefinition;
import ie.bitstep.mango.crypto.exceptions.NoHmacFieldsFoundException;
import ie.bitstep.mango.crypto.tokenizers.HmacTokenizer;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static ie.bitstep.mango.crypto.hmac.FieldValidator.validateSourceHmacField;
import static ie.bitstep.mango.crypto.utils.ReflectionUtils.getFieldStringValue;
import static ie.bitstep.mango.crypto.utils.ReflectionUtils.getFieldsByAnnotation;
import static java.util.Collections.emptySet;
import static java.util.Objects.nonNull;

/**
 * This is the most flexible and probably powerful strategy the library uses. However,
 * it might not be the most suitable for relational DBs. The reason for this is that it will generate a list of lookup
 * {@link HmacHolder hmacHolder} objects for fields marked with
 * {@link Hmac.Purposes#LOOKUP LOOKUP} and another separate list of unique values
 * {@link HmacHolder hmacHolder} objects for fields marked with
 * {@link Hmac.Purposes#UNIQUE UNIQUE}. This will probably mean
 * that the application has to store the lookup list in a separate table and the unique values in a unique values table
 * (with the correct unique constraint definitions). This could require from 1 to 3 inserts for each write operation
 * on a record and would involve the associated search queries needing an SQL JOIN (back to the actual entity).
 * This strategy is very suitable for document DBs such as MongoDB because these lists can be stored in the actual entity
 * which will have a negligible impact on performance (and probably makes for nicer looking search code).
 * <p>
 * This strategy is more powerful because the lists on an entity can support any number of HMAC values for each field
 * which means that tenants could have more than the standard maximum HMAC key list size of 2 (usually 1 but during
 * a key rotation 2), or we could generate multiple HMACs per field for search purposes (e.g. for a PAN we could
 * generate the original PAN, the PAN without dashes, the last 4 digits of the PAN...all for a single field).
 * This strategy can support passive HMAC key rotation since there could be a ton of keys on a tenant over time
 * (although that's not recommended!) plus it would allow updating to a new key (i.e. adding a third key)
 * in the middle of a key rotation (in case of a mistake with new key assignment) without any functional impact to
 * the application whatsoever.
 * </p>
 */
public class ListHmacFieldStrategy implements HmacStrategy {

	private final Map<Field, Hmac> entityHmacFields = new HashMap<>();
	private final UniqueGroupSet entityUniqueGroups = new UniqueGroupSet();
	private final Map<Field, Set<HmacTokenizer>> entityHmacTokenizers = new HashMap<>();
	private final HmacStrategyHelper hmacStrategyHelper;

	/**
	 * Creates a list-based HMAC strategy for the supplied entity class.
	 *
	 * @param annotatedEntityClass the entity class to inspect
	 * @param hmacStrategyHelper   helper used to compute HMACs
	 */
	public ListHmacFieldStrategy(Class<?> annotatedEntityClass, HmacStrategyHelper hmacStrategyHelper) {
		this.hmacStrategyHelper = hmacStrategyHelper;
		this.register(annotatedEntityClass);
	}

	/**
	 * Registers HMAC and unique group metadata for the entity class.
	 *
	 * @param annotatedEntityClass the entity class to register
	 */
	private void register(Class<?> annotatedEntityClass) {
		List<Field> hmacSourceFields = getFieldsByAnnotation(annotatedEntityClass, Hmac.class);
		validateEntity(annotatedEntityClass, hmacSourceFields);
		populateHmacFields(annotatedEntityClass, hmacSourceFields);
		populateNonHmacUniqueGroupFields(annotatedEntityClass);
		if (entityHmacFields.isEmpty() && entityUniqueGroups.isEmpty()) {
			throw new NoHmacFieldsFoundException(String.format("Class '%s' does not have any fields annotated with %s", annotatedEntityClass.getName(), Hmac.class.getSimpleName()));
		}
		validateUniqueGroupSet();
	}

	/**
	 * Validates that unique group ordering is sequential for each group.
	 */
	private void validateUniqueGroupSet() {
		entityUniqueGroups.getGroups().forEach((uniqueGroupName, uniqueGroup) -> {
			int count = 1;
			for (UniqueGroupMember uniqueGroupMember : uniqueGroup.getUniqueGroupWrappers()) {
				if (uniqueGroupMember.uniqueGroup().order() != count++) {
					throw new InvalidUniqueGroupDefinition(String.format("The fields in the unique group '%s' have invalid orderings", uniqueGroupMember.uniqueGroup().name()));
				}
			}
		});
	}

	/**
	 * Validates entity-level constraints for lookup and unique HMAC purposes.
	 *
	 * @param annotatedEntityClass the entity class to validate
	 * @param hmacSourceFields     fields annotated with {@link Hmac}
	 */
	private void validateEntity(Class<?> annotatedEntityClass, List<Field> hmacSourceFields) {
		validateLookupDefinition(annotatedEntityClass, hmacSourceFields);
		validateUniqueDefinition(annotatedEntityClass, hmacSourceFields);
	}

	/**
	 * Validates that unique HMAC purposes are consistent with entity interfaces.
	 *
	 * @param annotatedEntityClass the entity class to validate
	 * @param hmacSourceFields     fields annotated with {@link Hmac}
	 */
	private void validateUniqueDefinition(Class<?> annotatedEntityClass, List<Field> hmacSourceFields) {
		if (hmacSourceFields.stream()
				.map(field -> field.getAnnotation(Hmac.class))
				.flatMap(hmac -> Arrays.stream(hmac.purposes())).anyMatch(purposes -> purposes == Hmac.Purposes.UNIQUE)) {
			validateEntityClassUniqueDefinition(annotatedEntityClass);
		} else {
			validateEntityNotAssignableFromMissingPurpose(annotatedEntityClass, Hmac.Purposes.UNIQUE);
		}
	}

	/**
	 * Validates that lookup HMAC purposes are consistent with entity interfaces.
	 *
	 * @param annotatedEntityClass the entity class to validate
	 * @param hmacSourceFields     fields annotated with {@link Hmac}
	 */
	private void validateLookupDefinition(Class<?> annotatedEntityClass, List<Field> hmacSourceFields) {
		if (hmacSourceFields.stream()
				.map(field -> field.getAnnotation(Hmac.class))
				.flatMap(hmac -> Arrays.stream(hmac.purposes())).anyMatch(purposes -> purposes == Hmac.Purposes.LOOKUP)) {
			validateEntityClassLookupDefinition(annotatedEntityClass);
		} else {
			validateEntityNotAssignableFromMissingPurpose(annotatedEntityClass, Hmac.Purposes.LOOKUP);
		}
	}

	/**
	 * This is to stop applications from implementing one of the HMAC interfaces (e.g. {@link Lookup} or {@link Unique})
	 * but not having the corresponding {@link Hmac.Purposes purpose}
	 * (e.g. {@link Hmac.Purposes#LOOKUP LOOKUP} or
	 * {@link Hmac.Purposes#UNIQUE UNIQUE})
	 * on any of the {@link Hmac} fields. That would cause problems.
	 *
	 * @param annotatedEntityClass entity class being registered
	 * @param purpose              {@link Hmac.Purposes purpose} which we check is
	 *                             on at least one {@link Hmac} field on the class.
	 */
	private void validateEntityNotAssignableFromMissingPurpose(Class<?> annotatedEntityClass, Hmac.Purposes purpose) {
		if (correspondingInterface(purpose).isAssignableFrom(annotatedEntityClass)) {
			throw new NonTransientCryptoException(String.format("%1$s implements %2$s but does not have any fields marked with @%3$s with %4$s purpose." +
							" Please either add a %3$s field with %4$s purpose or remove 'implements %2$s' from this class",
					annotatedEntityClass.getSimpleName(), correspondingInterface(purpose).getSimpleName(),
					Hmac.class.getSimpleName(), purpose));
		}
	}

	/**
	 * Returns the interface associated with the supplied purpose.
	 *
	 * @param purpose the HMAC purpose
	 * @return the interface type
	 */
	private static Class<?> correspondingInterface(Hmac.Purposes purpose) {
		return purpose == Hmac.Purposes.LOOKUP ? Lookup.class : Unique.class;
	}

	/**
	 * Validates unique-purpose class requirements.
	 *
	 * @param annotatedEntityClass the entity class to validate
	 */
	private void validateEntityClassUniqueDefinition(Class<?> annotatedEntityClass) {
		validateEntityClassDefinition(annotatedEntityClass, Hmac.Purposes.UNIQUE, Unique.class);
	}

	/**
	 * Validates lookup-purpose class requirements.
	 *
	 * @param annotatedEntityClass the entity class to validate
	 */
	private void validateEntityClassLookupDefinition(Class<?> annotatedEntityClass) {
		validateEntityClassDefinition(annotatedEntityClass, Hmac.Purposes.LOOKUP, Lookup.class);
	}

	/**
	 * Validates that the entity class implements the required interface for the purpose.
	 *
	 * @param annotatedEntityClass the entity class to validate
	 * @param purpose              the HMAC purpose
	 * @param listAwareClass       the interface required for the purpose
	 */
	private void validateEntityClassDefinition(Class<?> annotatedEntityClass, Hmac.Purposes purpose,
											   Class<?> listAwareClass) {
		if (!listAwareClass.isAssignableFrom(annotatedEntityClass)) {
			throw new NonTransientCryptoException(String.format("%1$s has at least one field marked with @%2$s with %3$s " +
							"containing %4$s but this class does not implement %5$s. " +
							"Please make %1$s implements the %5$s interface if you want this entity class to use the %6$s strategy",
					annotatedEntityClass.getSimpleName(), Hmac.class.getSimpleName(),
					Hmac.Purposes.class.getSimpleName(), purpose, listAwareClass.getSimpleName(),
					this.getClass().getSimpleName()));
		}
	}

	/**
	 * Populates the HMAC field metadata and tokenizers for the entity.
	 *
	 * @param annotatedEntityClass the entity class to inspect
	 * @param hmacSourceFields     fields annotated with {@link Hmac}
	 */
	private void populateHmacFields(Class<?> annotatedEntityClass, List<Field> hmacSourceFields) {
		for (Field hmacSourceField : hmacSourceFields) {
			validateSourceHmacField(hmacSourceField, annotatedEntityClass);
			if (hmacSourceField.getAnnotationsByType(UniqueGroup.class).length > 0) {
				entityUniqueGroups.add(hmacSourceField);
				if (Arrays.stream(hmacSourceField.getAnnotation(Hmac.class).purposes()).anyMatch(purposes -> purposes == Hmac.Purposes.LOOKUP)) {
					// once a unique HMAC belongs to a UniqueGroup it only has a standalone HMAC calculation if it's
					// also for lookup purposes. Otherwise, it's either part of a group or it's not.
					entityHmacFields.put(hmacSourceField, hmacSourceField.getAnnotation(Hmac.class));
				}
			} else {
				entityHmacFields.put(hmacSourceField, hmacSourceField.getAnnotation(Hmac.class));
			}

			Class<? extends HmacTokenizer>[] hmacTokenizerClasses = hmacSourceField.getAnnotation(Hmac.class).hmacTokenizers();
			for (Class<? extends HmacTokenizer> hmacTokenizerClass : hmacTokenizerClasses) {
				try {
					entityHmacTokenizers.computeIfAbsent(hmacSourceField, field -> new HashSet<>())
							.add(hmacTokenizerClass.getDeclaredConstructor().newInstance());
				} catch (Exception e) {
					throw new HmacTokenizerInstantiationException(hmacTokenizerClass);
				}
			}
		}
	}

	/**
	 * Adds non-HMAC fields that are part of {@link UniqueGroup}s.
	 *
	 * @param annotatedEntityClass the entity class to inspect
	 */
	private void populateNonHmacUniqueGroupFields(Class<?> annotatedEntityClass) {
		Set<Field> nonHmacUniqueGroupFields = getFieldsByAnnotation(annotatedEntityClass, UniqueGroup.class).stream()
				.filter(field -> !field.isAnnotationPresent(Hmac.class))
				.collect(Collectors.toSet());
		if (!nonHmacUniqueGroupFields.isEmpty()) {
			if (!entityUniqueGroups.getGroups().keySet().containsAll(nonHmacUniqueGroupFields.stream()
					.flatMap(field -> Arrays.stream(field.getAnnotationsByType(UniqueGroup.class)))
					.map(UniqueGroup::name)
					.collect(Collectors.toSet()))) {
				throw new InvalidUniqueGroupDefinition(String.format("There are fields marked with %s which only have plain text fields in the group " +
								"but no corresponding HMAC field as part of the group. " +
								"Each Unique Group must contain at least one field marked with %s",
						UniqueGroup.class.getSimpleName(), Hmac.class.getSimpleName()));
			}
			entityUniqueGroups.addAll(nonHmacUniqueGroupFields);
		}
	}

	/**
	 * Calculates HMACs for the supplied entity using the default delegates.
	 *
	 * @param entity the entity to HMAC
	 */
	@Override
	public void hmac(Object entity) {
		this.hmac(entity, null);
	}

	/**
	 * Calculates HMACs for the supplied entity with an optional rekey delegate.
	 *
	 * @param entity                        the entity to HMAC
	 * @param listHmacFieldStrategyDelegate optional delegate for rekey operations
	 */
	void hmac(Object entity, ListHmacFieldStrategyDelegate listHmacFieldStrategyDelegate) {
		List<HmacHolder> lookupHmacs = new ArrayList<>();
		List<HmacHolder> uniqueHmacs = new ArrayList<>();
		List<CryptoKey> currentHmacKeys = listHmacFieldStrategyDelegate != null
				? listHmacFieldStrategyDelegate.getCurrentHmacKeys() : getCurrentHmacKeys();
		validateHmacKeys(currentHmacKeys);
		populateHmacHolders(entity, uniqueHmacs, lookupHmacs, currentHmacKeys);
		calculateHmacs(lookupHmacs, uniqueHmacs);
		replaceHmacs(entity, lookupHmacs, uniqueHmacs);
	}

	private void calculateHmacs(List<HmacHolder> lookupHmacs, List<HmacHolder> uniqueHmacs) {
		Set<HmacHolder> allHmacHolders = new HashSet<>();
		allHmacHolders.addAll(lookupHmacs);
		allHmacHolders.addAll(uniqueHmacs);
		List<HmacHolder> holdersToCalculate = allHmacHolders.stream()
				.filter(hmacHolder -> nonNull(hmacHolder.getValue()))
				.toList();
		if (!holdersToCalculate.isEmpty()) {
			hmacStrategyHelper.encryptionService().hmac(holdersToCalculate);
		}
	}

	/**
	 * Builds lookup and unique HMAC holder lists for the entity.
	 *
	 * @param entity                        the entity to inspect
	 * @param uniqueHmacs                   output list for unique HMACs
	 * @param lookupHmacs                   output list for lookup HMACs
	 * @param currentHmacKeys               keys for this operation
	 */
	private void populateHmacHolders(Object entity, List<HmacHolder> uniqueHmacs, List<HmacHolder> lookupHmacs, List<CryptoKey> currentHmacKeys) {
		for (Map.Entry<Field, Hmac> entry : entityHmacFields.entrySet()) {
			Field sourceField = entry.getKey();
			List<Hmac.Purposes> hmacPurposesForThisField = Arrays.asList(entry.getValue().purposes());
			String fieldValue = getFieldStringValue(entity, sourceField);
			Collection<HmacHolder> defaultHmacHoldersForThisField = getDefaultHmacHolders(currentHmacKeys, sourceField, fieldValue);

			if (hmacPurposesForThisField.contains(Hmac.Purposes.LOOKUP)) {
				lookupHmacs.addAll(defaultHmacHoldersForThisField);
				lookupHmacs.addAll(buildTokenizedHmacHolders(defaultHmacHoldersForThisField, sourceField));
			}

			if (hmacPurposesForThisField.contains(Hmac.Purposes.UNIQUE) && !belongsToGroup(sourceField) // groups are processed below
					&& (!entry.getValue().isOptionalUnique() || fieldValue != null)) { // only add unique HMACs for optional fields if the value is not null
				uniqueHmacs.addAll(defaultHmacHoldersForThisField);
			}
		}
		populateCompoundUniqueHmacs(entity, uniqueHmacs, currentHmacKeys);
	}

	/**
	 * Validates that at least one HMAC key is available.
	 *
	 * @param currentHmacKeys the current HMAC key list
	 */
	private static void validateHmacKeys(List<CryptoKey> currentHmacKeys) {
		if (currentHmacKeys == null || currentHmacKeys.isEmpty()) {
			throw new NoHmacKeysFoundException();
		}
	}

	/**
	 * Populates compound unique HMACs for unique groups.
	 *
	 * @param entity          the entity to inspect
	 * @param uniqueHmacs     output list for unique HMACs
	 * @param currentHmacKeys keys to calculate for this operation
	 */
	private void populateCompoundUniqueHmacs(Object entity, List<HmacHolder> uniqueHmacs, List<CryptoKey> currentHmacKeys) {
		UniqueGroupSet entityInstanceUniqueGroups = new UniqueGroupSet(this.entityUniqueGroups);
		entityInstanceUniqueGroups.getGroups().forEach((groupName, group) -> {
			for (UniqueGroupMember uniqueGroupMember : group.getUniqueGroupWrappers()) {
				String fieldValue = getFieldStringValue(entity, uniqueGroupMember.field());
				if (uniqueGroupMember.uniqueGroup().isOptional() && fieldValue == null) {
					return;
				}
			}
			StringBuilder valueToHmac = new StringBuilder();
			group.getUniqueGroupWrappers().forEach(uniqueGroupMember -> valueToHmac.append(getFieldStringValue(entity, uniqueGroupMember.field())));
			List<HmacHolder> defaultCompoundUniqueHmacHolders = currentHmacKeys.stream()
					.map(cryptoKey -> new HmacHolder(cryptoKey, valueToHmac.toString(), groupName))
					.toList();
			uniqueHmacs.addAll(defaultCompoundUniqueHmacHolders);
		});
	}

	/**
	 * Checks if the field belongs to a unique group.
	 *
	 * @param sourceField the field to check
	 * @return true if the field is part of a unique group
	 */
	private boolean belongsToGroup(Field sourceField) {
		return entityUniqueGroups.contains(sourceField);
	}

	private static void replaceHmacs(Object entity, List<HmacHolder> newLookupHmacs, List<HmacHolder> newUniqueValueHmacs) {
		if (Lookup.class.isAssignableFrom(entity.getClass())) {
			((Lookup) entity).setLookups(toCryptoShieldHmacHolders(newLookupHmacs));
		}
		if (Unique.class.isAssignableFrom(entity.getClass())) {
			((Unique) entity).setUniqueValues(toCryptoShieldHmacHolders(newUniqueValueHmacs));
		}
	}

	private static Collection<CryptoShieldHmacHolder> toCryptoShieldHmacHolders(List<HmacHolder> hmacHolders) {
		return hmacHolders.stream()
				.map(hmacHolder -> new CryptoShieldHmacHolder(hmacHolder.getCryptoKey().getId(), hmacHolder.getValue(),
						hmacHolder.getHmacAlias(), hmacHolder.getTokenizedRepresentation()))
				.collect(Collectors.toCollection(ArrayList::new));
	}

	/**
	 * Builds tokenized HMACs for the supplied field using configured tokenizers.
	 *
	 * @param defaultHmacHoldersForThisField default HMAC holders for the field
	 * @param sourceField                    the source field being tokenized
	 * @return a list of tokenized HMAC holders
	 */
	private Collection<HmacHolder> buildTokenizedHmacHolders(Collection<HmacHolder> defaultHmacHoldersForThisField, Field sourceField) {
		List<HmacHolder> tokenizedHmacHolders;
		tokenizedHmacHolders = defaultHmacHoldersForThisField.stream()
				.filter(hmacHolder -> hmacHolder.getValue() != null)
				.flatMap(hmacHolder -> entityHmacTokenizers.getOrDefault(sourceField, emptySet()).stream()
						.flatMap(hmacTokenizer -> hmacTokenizer.generateTokenizedValues(hmacHolder).stream()))
				.toList();
		return tokenizedHmacHolders;
	}

	/**
	 * Builds default HMAC holders for the supplied field and value.
	 *
	 * @param currentHmacKeys the current HMAC keys
	 * @param sourceField     the source field
	 * @param fieldValue      the field value
	 * @return default HMAC holders
	 */
	private Collection<HmacHolder> getDefaultHmacHolders(List<CryptoKey> currentHmacKeys, Field sourceField, String fieldValue) {
		return currentHmacKeys.stream()
				.map(cryptoKey -> new HmacHolder(cryptoKey, fieldValue, sourceField.getName()))
				.toList();
	}

	/**
	 * Returns the current list of HMAC keys.
	 *
	 * @return current HMAC keys
	 */
	List<CryptoKey> getCurrentHmacKeys() {
		return hmacStrategyHelper.cryptoKeyProvider().getCurrentHmacKeys();
	}
}
