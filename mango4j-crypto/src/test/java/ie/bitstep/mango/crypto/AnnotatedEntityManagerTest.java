package ie.bitstep.mango.crypto;

import ie.bitstep.mango.crypto.annotations.Encrypt;
import ie.bitstep.mango.crypto.annotations.EncryptedData;
import ie.bitstep.mango.crypto.annotations.EncryptionKeyId;
import ie.bitstep.mango.crypto.core.exceptions.NonTransientCryptoException;
import ie.bitstep.mango.crypto.hmac.DoubleHmacFieldStrategy;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.TestMockHmacEntity;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.TestMockHmacEntityWithNoEncryptFields;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithBothEncryptHmacAndCascadeEncryptFields;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithCollectionCascadeEncryptFields;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveNoOtherAnnotations;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCascadeEncryptAlso;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyEncrypt;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestInvalidEntityWithSingleFieldMarkedWithEncryptAndCascadeEncrypt;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.cascade.TestInvalidEntityWithSingleFieldMarkedWithHmacAndCascadeEncrypt;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.InvalidAnnotatedEntityCustomHmacStrategyNoDefaultConstructor;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.InvalidAnnotatedEntityMissingHmacStrategyToUseAnnotation;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.InvalidAnnotatedEntityNoHmacStrategyAnnotation;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.InvalidAnnotatedEntityNonTransientEncryptField;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.InvalidEntityWithEnableMigrationSupportAfterDeadline;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.InvalidEntityWithEnableMigrationSupportInvalidDate;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.NothingAnnotatedEntity;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.TestAnnotatedEntityForExceptionThrowingConstructor;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.TestAnnotatedEntityNoHmacFields;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.ValidEntityWithEnableMigrationSupportBeforeDeadline;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.ValidEntityWithEnableMigrationSupportToday;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.doublehmacstrategy.InvalidAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptedDataField;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.doublehmacstrategy.InvalidAnnotatedEntityForDoubleHmacFieldStrategyNonTransientHmacField;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.doublehmacstrategy.TestAnnotatedEntityForDoubleHmacFieldStrategy;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.doublehmacstrategy.TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation;
import ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.doublehmacstrategy.TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation;
import ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups;
import ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId;
import ie.bitstep.mango.crypto.testdata.implementations.hmacstrategies.MockHmacStrategyImpl;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;

import static ie.bitstep.mango.crypto.testdata.TestData.TEST_ENCRYPTED_DATA_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.TestData.TEST_ETHNICITY_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.TestData.TEST_PAN_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.TestData.TEST_USER_NAME_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups.HIGH_CONFIDENTIALITY_CIPHER_GROUP_NAME;
import static ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups.HIGH_CONFIDENTIALITY_ENCRYPTED_DATA_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups.HIGH_CONFIDENTIALITY_ENCRYPTION_KEY_ID_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups.LOW_CONFIDENTIALITY_CIPHER_GROUP_NAME;
import static ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups.LOW_CONFIDENTIALITY_ENCRYPTED_DATA_FIELD_NAME;
import static ie.bitstep.mango.crypto.testdata.entities.multipleciphergroups.TestAnnotatedEntityForMultipleCipherGroups.LOW_CONFIDENTIALITY_ENCRYPTION_KEY_ID_FIELD_NAME;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(MockitoExtension.class)
class AnnotatedEntityManagerTest {

	@Mock
	private HmacStrategyHelper mockHmacStrategyHelper;

	private static List<Field> encryptedFields(AnnotatedEntityManager manager, Class<?> entityType) {
		return manager.getCipherGroups(entityType).stream()
				.flatMap(group -> group.sourceFields().stream())
				.toList();
	}

	@SuppressWarnings("OptionalGetWithoutIsPresent")
	@Test
	@DisplayName("Constructor test for entity class with both encrypt and HMAC fields and a derived @HmacStrategyToUse annotation on the entity")
	void constructor() throws NoSuchFieldException, IllegalAccessException {
		Field encryptedDataField = TestAnnotatedEntityForDoubleHmacFieldStrategy.class.getDeclaredField(TEST_ENCRYPTED_DATA_FIELD_NAME);
		TestAnnotatedEntityForDoubleHmacFieldStrategy entity = new TestAnnotatedEntityForDoubleHmacFieldStrategy();
		TestAnnotatedEntityForDoubleHmacFieldStrategy.class.getDeclaredField(TEST_PAN_FIELD_NAME).setAccessible(false);

		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(
				List.of(TestAnnotatedEntityForDoubleHmacFieldStrategy.class), mockHmacStrategyHelper);

		CipherGroup cipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityForDoubleHmacFieldStrategy.class).stream().findFirst().orElseThrow();
		assertThat(cipherGroup.targetField())
				.isEqualTo(encryptedDataField);
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategy.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategy.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategy.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		assertThat(cipherGroup.keyIdField()).isNotNull();

		// Make sure all fields are settable
		for (Field field : encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategy.class)) {
			field.set(entity, TEST_PAN_FIELD_NAME);
		}

		assertThat(annotatedEntityManager.getHmacStrategy(TestAnnotatedEntityForDoubleHmacFieldStrategy.class).get())
				.isInstanceOf(DoubleHmacFieldStrategy.class);

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestAnnotatedEntityForDoubleHmacFieldStrategy.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestAnnotatedEntityForDoubleHmacFieldStrategy.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestAnnotatedEntityForDoubleHmacFieldStrategy.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
	}

	@SuppressWarnings("OptionalGetWithoutIsPresent")
	@Test
	@DisplayName("Constructor test for entity with @HmacStrategyToUse annotation directly on the class")
	void constructorTopLevelHmacStrategyAnnotation() throws NoSuchFieldException, IllegalAccessException {
		TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation entity = new TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation();
		TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class.getDeclaredField(TEST_PAN_FIELD_NAME).setAccessible(false);

		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(
				List.of(TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class), mockHmacStrategyHelper);

		CipherGroup cipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class).stream().findFirst().orElseThrow();
		assertThat(cipherGroup.targetField()).isEqualTo(TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class.getDeclaredField(TEST_ENCRYPTED_DATA_FIELD_NAME));
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		assertThat(cipherGroup.keyIdField()).isEqualTo(TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class.getDeclaredField("encryptionKeyId"));

		// Make sure all fields are settable
		for (Field field : encryptedFields(annotatedEntityManager, TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class)) {
			field.set(entity, TEST_PAN_FIELD_NAME);
		}

		assertThat(annotatedEntityManager.getHmacStrategy(TestAnnotatedEntityTopLevelHmacFieldStrategyAnnotation.class).get()).isInstanceOf(DoubleHmacFieldStrategy.class);
	}

	@Test
	@DisplayName("Constructor test for entity with @EncryptionKeyId annotation on a non String field type")
	void constructorNonStringEncryptionKeyIdField() {
		class TestEntityIntEncryptionKeyId {
			@Encrypt
			private transient String sourceField;

			@EncryptedData
			private String encryptedData;

			@EncryptionKeyId
			private int encryptionKeyId;
		}

		List<Class<?>> annotatedEntityClasses = List.of(TestEntityIntEncryptionKeyId.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("TestEntityIntEncryptionKeyId has a field of type int marked with EncryptionKeyId. Please change this field type to String");
	}

	@SuppressWarnings("OptionalGetWithoutIsPresent")
	@Test
	@DisplayName("Constructor test for default single cipher-group entity without an @EncryptionKeyId annotation")
	void constructorNoEncryptionKeyIdAnnotationForDefaultSingleCipherGroupEntity() throws NoSuchFieldException, IllegalAccessException {
		Field encryptedDataField = TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class.getDeclaredField(TEST_ENCRYPTED_DATA_FIELD_NAME);
		TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation entity = new TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation();
		TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class.getDeclaredField(TEST_PAN_FIELD_NAME).setAccessible(false);

		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(List.of(TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class), mockHmacStrategyHelper);

		CipherGroup cipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class).stream().findFirst().orElseThrow();
		assertThat(cipherGroup.targetField()).isEqualTo(encryptedDataField);

		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		assertThat(cipherGroup.keyIdField()).isNull();

		// Make sure all fields are settable
		for (Field field : encryptedFields(annotatedEntityManager, TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class)) {
			field.set(entity, TEST_PAN_FIELD_NAME);
		}

		assertThat(annotatedEntityManager.getHmacStrategy(TestAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptionKeyIdAnnotation.class).get()).isInstanceOf(DoubleHmacFieldStrategy.class);
	}

	@Test
	@DisplayName("Constructor test for default single cipher-group entity with an @EncryptionKeyId annotation with a different cipherGroup name")
	void constructorNoEncryptionKeyIdAnnotationForDefaultSingleCipherGroupEntityX() throws NoSuchFieldException, IllegalAccessException {
		Field lowConfidentialityEncryptedDataField = TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class.getDeclaredField("lowConfidentialityEncryptedData");
		TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class.getDeclaredField(TEST_USER_NAME_FIELD_NAME).setAccessible(false);
		Field highConfidentialityEncryptedDataField = TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class.getDeclaredField("highConfidentialityEncryptedData");
		TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class.getDeclaredField(TEST_PAN_FIELD_NAME).setAccessible(false);

		TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId entity = new TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId();
		TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class.getDeclaredField(TEST_PAN_FIELD_NAME).setAccessible(false);

		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(List.of(TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class), mockHmacStrategyHelper);

		CipherGroup lowConfidentialityCipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class).stream()
				.filter(cipherGroup1 -> "lowConfidentiality".equals(cipherGroup1.cipherGroupName()))
				.findFirst().orElseThrow();
		assertThat(lowConfidentialityCipherGroup.targetField()).isEqualTo(lowConfidentialityEncryptedDataField);
		assertThat(lowConfidentialityCipherGroup.keyIdField()).isNull();
		assertThat(lowConfidentialityCipherGroup.cipherGroupName()).isEqualTo("lowConfidentiality");

		CipherGroup highConfidentialityCipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class).stream()
				.filter(cipherGroup1 -> "highConfidentiality".equals(cipherGroup1.cipherGroupName()))
				.findFirst().orElseThrow();
		assertThat(highConfidentialityCipherGroup.targetField()).isEqualTo(highConfidentialityEncryptedDataField);
		assertThat(highConfidentialityCipherGroup.keyIdField()).isEqualTo(TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class.getDeclaredField("highConfidentialityEncryptionKeyId"));
		assertThat(highConfidentialityCipherGroup.cipherGroupName()).isEqualTo("highConfidentiality");

		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();

		// Make sure all fields are settable
		for (Field field : encryptedFields(annotatedEntityManager, TestAnnotatedEntityForMultipleCipherGroupsOneGroupHasNoMatchingEncryptionKeyId.class)) {
			field.set(entity, TEST_PAN_FIELD_NAME);
		}
	}

	@Test
	@DisplayName("Constructor test for entity without an @EncryptionKeyId annotation")
	void constructorNoEncryptionKeyIdAnnotation() throws NoSuchFieldException, IllegalAccessException {
		TestAnnotatedEntityForMultipleCipherGroups entity = new TestAnnotatedEntityForMultipleCipherGroups();

		Field lowConfidentialityEncryptedDataField = TestAnnotatedEntityForMultipleCipherGroups.class.getDeclaredField(LOW_CONFIDENTIALITY_ENCRYPTED_DATA_FIELD_NAME);
		TestAnnotatedEntityForMultipleCipherGroups.class.getDeclaredField(TEST_USER_NAME_FIELD_NAME).setAccessible(false);
		Field highConfidentialityEncryptedDataField = TestAnnotatedEntityForMultipleCipherGroups.class.getDeclaredField(HIGH_CONFIDENTIALITY_ENCRYPTED_DATA_FIELD_NAME);
		TestAnnotatedEntityForMultipleCipherGroups.class.getDeclaredField(TEST_PAN_FIELD_NAME).setAccessible(false);

		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(List.of(TestAnnotatedEntityForMultipleCipherGroups.class), mockHmacStrategyHelper);

		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForMultipleCipherGroups.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityForMultipleCipherGroups.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();

		CipherGroup lowConfidentialityCipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityForMultipleCipherGroups.class).stream()
				.filter(group -> group.cipherGroupName().equals(LOW_CONFIDENTIALITY_CIPHER_GROUP_NAME)).findFirst().orElseThrow();
		assertThat(lowConfidentialityCipherGroup.targetField()).isEqualTo(lowConfidentialityEncryptedDataField);
		assertThat(lowConfidentialityCipherGroup.keyIdField()).isEqualTo(TestAnnotatedEntityForMultipleCipherGroups.class.getDeclaredField(LOW_CONFIDENTIALITY_ENCRYPTION_KEY_ID_FIELD_NAME));

		CipherGroup highConfidentialityCipherGroup = annotatedEntityManager.getCipherGroups(TestAnnotatedEntityForMultipleCipherGroups.class).stream()
				.filter(group -> group.cipherGroupName().equals(HIGH_CONFIDENTIALITY_CIPHER_GROUP_NAME)).findFirst().orElseThrow();
		assertThat(highConfidentialityCipherGroup.targetField()).isEqualTo(highConfidentialityEncryptedDataField);
		assertThat(highConfidentialityCipherGroup.keyIdField()).isEqualTo(TestAnnotatedEntityForMultipleCipherGroups.class.getDeclaredField(HIGH_CONFIDENTIALITY_ENCRYPTION_KEY_ID_FIELD_NAME));

		// Make sure all fields are settable
		for (Field field : encryptedFields(annotatedEntityManager, TestAnnotatedEntityForMultipleCipherGroups.class)) {
			field.set(entity, TEST_PAN_FIELD_NAME);
		}
	}

	@Test
	@DisplayName("Constructor test for entity with an @EncryptionKeyId cipherGroup that does not match any @Encrypt cipherGroup")
	void constructorEncryptionKeyIdCipherGroupMismatch() {
		class TestEntityForCipherGroupMismatch {
			@Encrypt(cipherGroup = "group-a")
			private transient String pan;
			@EncryptedData(cipherGroup = "group-a")
			private String encryptedPan;
			@EncryptionKeyId(cipherGroup = "group-b")
			private String encryptionKeyId;
		}

		assertThatThrownBy(() -> new AnnotatedEntityManager(List.of(TestEntityForCipherGroupMismatch.class), mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("TestEntityForCipherGroupMismatch has a field marked with @EncryptionKeyId whose cipherGroup value does not match any field marked with @Encrypt");
	}

	@Test
	@DisplayName("Constructor test for entity with multiple @EncryptionKeyId fields for the same cipher group")
	void constructorMultipleEncryptionKeyIdFieldsForCipherGroup() {
		class TestEntityWithDuplicateEncryptionKeyIdFields {
			@Encrypt(cipherGroup = "group-a")
			private transient String pan;
			@EncryptedData(cipherGroup = "group-a")
			private String encryptedPan;
			@EncryptionKeyId(cipherGroup = "group-a")
			private String firstEncryptionKeyId;
			@EncryptionKeyId(cipherGroup = "group-a")
			private String secondEncryptionKeyId;
		}

		assertThatThrownBy(() -> new AnnotatedEntityManager(List.of(TestEntityWithDuplicateEncryptionKeyIdFields.class), mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("TestEntityWithDuplicateEncryptionKeyIdFields has multiple fields marked with @EncryptionKeyId for cipher group group-a");
	}

	@Test
	@DisplayName("Constructor test for entity with multiple @EncryptedData fields for the same cipher group")
	void constructorMultipleEncryptedDataFieldsForCipherGroup() {
		class TestEntityWithDuplicateEncryptedDataFields {
			@Encrypt
			private transient String pan;
			@EncryptedData
			private String firstEncryptedData;
			@EncryptedData
			private String secondEncryptedData;
		}

		assertThatThrownBy(() -> new AnnotatedEntityManager(List.of(TestEntityWithDuplicateEncryptedDataFields.class), mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("TestEntityWithDuplicateEncryptedDataFields has multiple fields marked with @EncryptedData for the same cipherGroup ''. " +
						"Please ensure that each cipherGroup has only one field annotated with @EncryptedData");
	}

	@Test
	@DisplayName("Constructor test for entity with an @Encrypt field but without a corresponding @EncryptedData field")
	void constructorNoEncryptedBlobFieldForEncryptField() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptedDataField.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("InvalidAnnotatedEntityForDoubleHmacFieldStrategyNoEncryptedDataField has a field marked with @Encrypt but without a " +
						"corresponding field marked with @EncryptedData");
	}

	@Test
	@DisplayName("Constructor test for an @Encrypt field without @EncryptedData in a named cipher group")
	void constructorNoEncryptedBlobFieldForNamedCipherGroup() {
		class TestEntityWithoutEncryptedDataForNamedCipherGroup {
			@Encrypt(cipherGroup = "group-a")
			private transient String pan;
		}

		assertThatThrownBy(() -> new AnnotatedEntityManager(List.of(TestEntityWithoutEncryptedDataForNamedCipherGroup.class), mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("TestEntityWithoutEncryptedDataForNamedCipherGroup has a field marked with @Encrypt for cipher group group-a " +
						"but without a corresponding field marked with @EncryptedData");
	}

	@Test
	@DisplayName("Constructor test for entity with a non-transient @Encrypt field")
	void constructorNonTransientEncryptField() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidAnnotatedEntityNonTransientEncryptField.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("InvalidAnnotatedEntityNonTransientEncryptField has a field named ethnicity marked with " +
						"@Encrypt but it is not transient. Please mark any fields annotated with @Encrypt as transient");
	}

	@Test
	@DisplayName("Constructor test for entity with a non-transient @Hmac field")
	void constructorNonTransientHmacField() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidAnnotatedEntityForDoubleHmacFieldStrategyNonTransientHmacField.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("InvalidAnnotatedEntityForDoubleHmacFieldStrategyNonTransientHmacField has a field named pan marked with " +
						"@Hmac but it is not transient. Please mark any fields annotated with @Hmac as transient");
	}

	@SuppressWarnings("DataFlowIssue")
	@Test
	@DisplayName("Constructor test for a null entity list")
	void constructorNullEntityClassList() {
		assertThatThrownBy(() -> new AnnotatedEntityManager(null, mockHmacStrategyHelper))
				.isInstanceOf(NullPointerException.class)
				.hasMessage("Constructor parameters cannot be null");
	}

	@Test
	@DisplayName("Constructor test for an entity list with a single null element")
	void constructorNullEntityClass() {
		ArrayList<Class<?>> annotatedEntityClasses = new ArrayList<>();
		annotatedEntityClasses.add(null);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NullPointerException.class)
				.hasMessage("Constructor parameters cannot be null");
	}

	@Test
	@DisplayName("Constructor test for an empty entity list")
	void constructorEmptyEntityClassList() {
		List<Class<?>> annotatedEntityClasses = List.of();

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NullPointerException.class)
				.hasMessage("Constructor parameters cannot be null");
	}

	@Test
	@DisplayName("Constructor test for an entity which uses a HmacStrategy whose constructor throws an error on instance creation")
	void constructorHmacStrategyExceptionThrowingConstructor() {
		List<Class<?>> annotatedEntityClasses = List.of(TestAnnotatedEntityForExceptionThrowingConstructor.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Could not create an instance of HmacStrategyExceptionThrowingConstructor class. Please make sure it has a constructor which accepts an HmacStrategyHelper object");
	}

	@Test
	@DisplayName("Constructor test for an entity which has no HMAC fields")
	void constructorNoHmacFields() throws NoSuchFieldException {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(List.of(TestAnnotatedEntityNoHmacFields.class), mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getCipherGroups(TestAnnotatedEntityNoHmacFields.class).stream().findFirst().orElseThrow().targetField())
				.isEqualTo(TestAnnotatedEntityNoHmacFields.class.getDeclaredField("encryptedData"));

		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityNoHmacFields.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityNoHmacFields.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestAnnotatedEntityNoHmacFields.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestAnnotatedEntityNoHmacFields.class)).isNotPresent();
	}

	@Test
	@DisplayName("Constructor test for an entity which has HMAC fields but no @HmacStrategyToUse defined")
	void constructorNoHmacStrategyAnnotation() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidAnnotatedEntityNoHmacStrategyAnnotation.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("No @HmacStrategyToUse annotation was found on class InvalidAnnotatedEntityNoHmacStrategyAnnotation, " +
						"even though there were fields marked with the @Hmac Annotation. If you want to HMAC some fields make sure " +
						"to add the @HmacStrategyToUse annotation to the InvalidAnnotatedEntityNoHmacStrategyAnnotation class.");
	}

	@Test
	@DisplayName("Constructor test for an entity which uses a HmacStrategy which does not have a constructor which accepts the parameters (Class, HmacStrategyHelper)")
	void constructorNoDefaultConstructor() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidAnnotatedEntityCustomHmacStrategyNoDefaultConstructor.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Could not create an instance of InvalidCustomHmacStrategyNoDefaultConstructor class. Please make sure it has a constructor which accepts an HmacStrategyHelper object");
	}

	@Test
	@DisplayName("Constructor test for an entity which has a derived @HmacStrategyToUse defined incorrectly (missing the @HmacStrategyToUse annotation)")
	void constructorMissingHmacStrategy() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidAnnotatedEntityMissingHmacStrategyToUseAnnotation.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("No @HmacStrategyToUse annotation was found on class InvalidAnnotatedEntityMissingHmacStrategyToUseAnnotation, " +
						"even though there were fields marked with the @Hmac Annotation. If you want to HMAC some fields make sure " +
						"to add the @HmacStrategyToUse annotation to the InvalidAnnotatedEntityMissingHmacStrategyToUseAnnotation class.");
	}

	@Test
	@DisplayName("Constructor test for entity class without any confidential fields")
	void constructorWithNoConfidentialFields() {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(
				List.of(NothingAnnotatedEntity.class), mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getCipherGroups(NothingAnnotatedEntity.class)).isEmpty();
		assertThat(encryptedFields(annotatedEntityManager, NothingAnnotatedEntity.class)).isEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(NothingAnnotatedEntity.class)).isEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(NothingAnnotatedEntity.class)).isEmpty();
	}

	@Test
	@DisplayName("Constructor test for an entity which has no @Encrypt fields")
	void constructorOnlyHmacFields() {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(List.of(TestMockHmacEntityWithNoEncryptFields.class), mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getCipherGroups(TestMockHmacEntityWithNoEncryptFields.class)).isEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntityWithNoEncryptFields.class)).isEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntityWithNoEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntityWithNoEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestMockHmacEntityWithNoEncryptFields.class)).isPresent();
	}

	@Test
	@DisplayName("Constructor test for an entity which only has @CascadeEncrypt fields")
	void constructorOnlyCascadeEncryptFields() throws NoSuchFieldException {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(List.of(TestMockHmacEntity.class, TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class), mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getCipherGroups(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class)).isEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class)).isEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class)).isEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class)).isNotPresent();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestMockHmacEntity.class)).isEmpty();

		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class))
				.hasSize(2)
				.filteredOn(field -> field.getName().equals("testMockHmacEntity1")).isNotEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class))
				.filteredOn(field -> field.getName().equals("testMockHmacEntity2")).isNotEmpty();

		CipherGroup cipherGroup = annotatedEntityManager.getCipherGroups(TestMockHmacEntity.class).stream().findFirst().orElseThrow();
		assertThat(cipherGroup.targetField())
				.isEqualTo(TestMockHmacEntity.class.getDeclaredField("encryptedData"));

		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		assertThat(cipherGroup.keyIdField()).isNotNull();
		assertThat(annotatedEntityManager.getHmacStrategy(TestMockHmacEntity.class)).isPresent();
	}

	@Test
	@DisplayName("Constructor test for an entity which has @Encrypt, @Hmac and @CascadeEncrypt fields")
	void constructorBothEncryptAndHmacAndCascadeEncryptFields() throws NoSuchFieldException {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(
				List.of(TestMockHmacEntity.class, TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class),
				mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestMockHmacEntity.class)).isEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.hasSize(2)
				.filteredOn(field -> field.getName().equals("testMockHmacEntity1")).isNotEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals("testMockHmacEntity2")).isNotEmpty();

		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		CipherGroup cipherGroup = annotatedEntityManager.getCipherGroups(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class).stream().findFirst().orElseThrow();
		assertThat(cipherGroup.targetField())
				.isEqualTo(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class.getDeclaredField("encryptedData"));
		assertThat(cipherGroup.keyIdField()).isNotNull();
		assertThat(annotatedEntityManager.getHmacStrategy(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.containsInstanceOf(MockHmacStrategyImpl.class);

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithBothEncryptHmacAndCascadeEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();


		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();
		CipherGroup cipherGroup1 = annotatedEntityManager.getCipherGroups(TestMockHmacEntity.class).stream().findFirst().orElseThrow();
		assertThat(cipherGroup1.targetField())
				.isEqualTo(TestMockHmacEntity.class.getDeclaredField("encryptedData"));
		assertThat(cipherGroup1.keyIdField()).isNotNull();
		assertThat(annotatedEntityManager.getHmacStrategy(TestMockHmacEntity.class))
				.containsInstanceOf(MockHmacStrategyImpl.class);

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntity.class))
				.filteredOn(field -> field.getName().equals(TEST_ETHNICITY_FIELD_NAME)).isNotEmpty();

	}

	@Test
	@DisplayName("Constructor test for an entity which has @CascadeEncrypt fields on types that only have @Hmac fields inside")
	void constructorForCascadeEncryptFieldsWithOnlyHmacsInside() {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(
				List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class, TestMockHmacEntityWithNoEncryptFields.class),
				mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestMockHmacEntityWithNoEncryptFields.class)).isEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class))
				.hasSize(2)
				.filteredOn(field -> field.getName().equals("testMockHmacEntityWithNoEncryptFields1")).isNotEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class))
				.filteredOn(field -> field.getName().equals("testMockHmacEntityWithNoEncryptFields2")).isNotEmpty();

		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class)).isEmpty();
		assertThat(annotatedEntityManager.getCipherGroups(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class)).isEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class)).isEmpty();

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class)).isEmpty();

		assertThat(encryptedFields(annotatedEntityManager, TestMockHmacEntityWithNoEncryptFields.class)).isEmpty();
		assertThat(annotatedEntityManager.getCipherGroups(TestMockHmacEntityWithNoEncryptFields.class)).isEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestMockHmacEntityWithNoEncryptFields.class)).containsInstanceOf(MockHmacStrategyImpl.class);

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntityWithNoEncryptFields.class))
				.hasSize(2)
				.filteredOn(field -> field.getName().equals(TEST_PAN_FIELD_NAME)).isNotEmpty();
		assertThat(annotatedEntityManager.getAllConfidentialFields(TestMockHmacEntityWithNoEncryptFields.class))
				.filteredOn(field -> field.getName().equals(TEST_USER_NAME_FIELD_NAME)).isNotEmpty();

	}

	@Test
	@DisplayName("Constructor test for an entity which has @CascadeEncrypt fields with only @CascadeEncrypt fields on Collections inside")
	void constructorCascadeEncryptFieldsWithCascadeEncryptCollectionFieldsInside() {
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(
				List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class,
						TestEntityWithCollectionCascadeEncryptFields.class),
				mockHmacStrategyHelper);

		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithCollectionCascadeEncryptFields.class))
				.hasSize(1)
				.filteredOn(field -> field.getName().equals("testMockHmacEntities")).isNotEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class))
				.hasSize(2)
				.filteredOn(field -> field.getName().equals("testEntityWithCollectionCascadeEncryptFields1")).isNotEmpty();
		assertThat(annotatedEntityManager.getFieldsToCascadeEncrypt(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class))
				.filteredOn(field -> field.getName().equals("testEntityWithCollectionCascadeEncryptFields2")).isNotEmpty();

		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class)).isEmpty();
		assertThat(annotatedEntityManager.getCipherGroups(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class)).isEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class)).isEmpty();

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCollectionCascadeEncryptField.class)).isEmpty();

		assertThat(encryptedFields(annotatedEntityManager, TestEntityWithCollectionCascadeEncryptFields.class)).isEmpty();
		assertThat(annotatedEntityManager.getCipherGroups(TestEntityWithCollectionCascadeEncryptFields.class)).isEmpty();
		assertThat(annotatedEntityManager.getHmacStrategy(TestEntityWithCollectionCascadeEncryptFields.class)).isEmpty();

		assertThat(annotatedEntityManager.getAllConfidentialFields(TestEntityWithCollectionCascadeEncryptFields.class)).isEmpty();
	}

	@Test
	@DisplayName("Constructor test for an invalid entity which has both @Encrypt and @CascadeEncrypt fields")
	void constructorInvalidEntityWithFieldMarkedWithBothEncryptAndCascadeEncrypt() {
		List<Class<?>> annotatedEntityClasses = List.of(TestMockHmacEntity.class, TestInvalidEntityWithSingleFieldMarkedWithEncryptAndCascadeEncrypt.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Fields marked with @CascadeEncrypt cannot also be marked with @Encrypt or @Hmac");
	}

	@Test
	@DisplayName("Constructor test for an invalid entity which has both @Encrypt and @CascadeEncrypt fields")
	void constructorInvalidEntityWithFieldMarkedWithBothHmacAndCascadeEncrypt() {
		List<Class<?>> annotatedEntityClasses = List.of(TestMockHmacEntity.class, TestInvalidEntityWithSingleFieldMarkedWithHmacAndCascadeEncrypt.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Fields marked with @CascadeEncrypt cannot also be marked with @Encrypt or @Hmac");
	}

	@Test
	@DisplayName("Constructor test for a valid entity with a @CascadeEncrypt field but whose type has both @Encrypt and @Hmac but isn't registered")
	void constructorEntityWithFieldMarkedWithCascadeEncryptButNotRegistered() {
		List<Class<?>> annotatedEntityClasses = List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveEncryptAndHmac.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Field 'testMockHmacEntity1' was marked with @CascadeEncrypt but the field type is 'class ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.TestMockHmacEntity' which wasn't registered. You'll also need to register this type");
	}

	@Test
	@DisplayName("Constructor test for a valid entity with a @CascadeEncrypt field but whose type only has @Encrypt but isn't registered")
	void constructorEntityWithFieldMarkedWithCascadeEncryptAndWhereTheFieldOnlyHasEncryptButNotRegistered() {
		List<Class<?>> annotatedEntityClasses = List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyEncrypt.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Field 'testAnnotatedEntityNoHmacFields1' was marked with @CascadeEncrypt but the field type is 'class ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.custom.TestAnnotatedEntityNoHmacFields' which wasn't registered. You'll also need to register this type");
	}

	@Test
	@DisplayName("Constructor test for a valid entity with a @CascadeEncrypt field but whose type only has @Hmac but isn't registered")
	void constructorEntityWithFieldMarkedWithCascadeEncryptAndWhereTheFieldOnlyHasHmacButNotRegistered() {
		List<Class<?>> annotatedEntityClasses = List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyHmac.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Field 'testMockHmacEntityWithNoEncryptFields1' was marked with @CascadeEncrypt but the field type is 'class ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.TestMockHmacEntityWithNoEncryptFields' which wasn't registered. You'll also need to register this type");
	}

	@Test
	@DisplayName("Constructor test for a valid entity with a @CascadeEncrypt field but whose type only has @CascadeEncrypt but isn't registered")
	void constructorEntityWithFieldMarkedWithCascadeEncryptAndWhereTheFieldOnlyHasCascadeEncryptButNotRegistered() {
		List<Class<?>> annotatedEntityClasses = List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveOnlyCascadeEncryptAlso.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Field 'testMockHmacEntity1' was marked with @CascadeEncrypt but the field type is 'class ie.bitstep.mango.crypto.testdata.entities.hmacstrategies.TestMockHmacEntity' which wasn't registered. You'll also need to register this type");
	}

	@Test
	@DisplayName("Constructor test for a valid entity with a @CascadeEncrypt field but whose type has no annotations")
	void constructorEntityWithFieldMarkedWithCascadeEncryptAndWhereTheFieldHasNoAnnotations() {
		List<Class<?>> annotatedEntityClasses = List.of(TestEntityWithOnlyCascadeEncryptFieldsWhoseTypesHaveNoOtherAnnotations.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessage("Field 'nothingAnnotatedEntity1' was marked with @CascadeEncrypt but didn't have @Encrypt or @Hmac fields and also didn't have @CascadeEncrypt fields either. Any fields marked with @CascadeEncrypt must either be encryptable objects or else contain further @CascadeEncrypt fields");
	}

	@Test
	@DisplayName("Constructor test for entity with @EnableMigrationSupport before deadline - should log warning and succeed")
	void constructorWithEnableMigrationSupportBeforeDeadline() {
		List<Class<?>> annotatedEntityClasses = List.of(ValidEntityWithEnableMigrationSupportBeforeDeadline.class);

		// Should not throw exception, just log warning
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper);

		assertThat(encryptedFields(annotatedEntityManager, ValidEntityWithEnableMigrationSupportBeforeDeadline.class))
				.hasSize(1)
				.first()
				.satisfies(field -> assertThat(field.getName()).isEqualTo("email"));
	}

	@Test
	@DisplayName("Constructor test for entity with @EnableMigrationSupport after deadline - should log error but succeed")
	void constructorWithEnableMigrationSupportAfterDeadline() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidEntityWithEnableMigrationSupportAfterDeadline.class);

		// Should log ERROR but not throw exception
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper);

		assertThat(encryptedFields(annotatedEntityManager, InvalidEntityWithEnableMigrationSupportAfterDeadline.class))
				.hasSize(1)
				.first()
				.satisfies(field -> assertThat(field.getName()).isEqualTo("email"));
	}

	@Test
	@DisplayName("Constructor test for entity with @EnableMigrationSupport with invalid date format - should throw exception")
	void constructorWithEnableMigrationSupportInvalidDate() {
		List<Class<?>> annotatedEntityClasses = List.of(InvalidEntityWithEnableMigrationSupportInvalidDate.class);

		assertThatThrownBy(() -> new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper))
				.isInstanceOf(NonTransientCryptoException.class)
				.hasMessageContaining("Field InvalidEntityWithEnableMigrationSupportInvalidDate.email has @EnableMigrationSupport with invalid completedBy date format 'invalid-date'. Expected format: YYYY-MM-DD");
	}

	@Test
	@DisplayName("Constructor test for entity with @EnableMigrationSupport where deadline is today - should log warning and succeed")
	void constructorWithEnableMigrationSupportToday() {
		List<Class<?>> annotatedEntityClasses = List.of(ValidEntityWithEnableMigrationSupportToday.class);

		// Should not throw exception when deadline is today (today is not after today)
		AnnotatedEntityManager annotatedEntityManager = new AnnotatedEntityManager(annotatedEntityClasses, mockHmacStrategyHelper);

		assertThat(encryptedFields(annotatedEntityManager, ValidEntityWithEnableMigrationSupportToday.class))
				.hasSize(1)
				.first()
				.satisfies(field -> assertThat(field.getName()).isEqualTo("email"));
	}
}