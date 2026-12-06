package ie.bitstep.mango.crypto.hmac;

import ie.bitstep.mango.crypto.annotations.UniqueGroup;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.assertj.core.api.Assertions.assertThat;

class UniqueGroupMemberTest {
	private static final String SOME_TEST_FIELD_WITH_UNIQUE_GROUP_ANNOTATION_FIELD_NAME = "someTestFieldWithUniqueGroupAnnotation";
	private static final String TEST_GROUP_NAME = "test-group";
	private static final int TEST_GROUP_ORDER = 1;

	@UniqueGroup(name = TEST_GROUP_NAME, order = TEST_GROUP_ORDER)
	private String someTestFieldWithUniqueGroupAnnotation;

	@Test
	void constructor() throws NoSuchFieldException {
		Field fieldWithUniqueGroupAnnotation = this.getClass().getDeclaredField(SOME_TEST_FIELD_WITH_UNIQUE_GROUP_ANNOTATION_FIELD_NAME);
		UniqueGroup uniqueGroupAnnotation = fieldWithUniqueGroupAnnotation.getDeclaredAnnotation(UniqueGroup.class);

		UniqueGroupMember uniqueGroupMember =
				new UniqueGroupMember(uniqueGroupAnnotation,
						fieldWithUniqueGroupAnnotation);

		assertThat(uniqueGroupMember.field()).isEqualTo(fieldWithUniqueGroupAnnotation);
		assertThat(uniqueGroupMember.uniqueGroup()).isEqualTo(uniqueGroupAnnotation);
	}

	@Test
	void comparesOrderBeforeFieldName() throws NoSuchFieldException {
		UniqueGroupMember first = member(ParentFields.class, "zulu");
		UniqueGroupMember second = member(ParentFields.class, "alpha");

		assertThat(first.compareTo(second)).isNegative();
		assertThat(second.compareTo(first)).isPositive();
	}

	@Test
	void comparesDeclaringClassesBeforeFieldNames() throws NoSuchFieldException {
		UniqueGroupMember parent = member(ParentFields.class, "beta");
		UniqueGroupMember child = member(ChildFields.class, "zulu");
		UniqueGroupMember parentShared = member(ParentFields.class, "shared");
		UniqueGroupMember childShared = member(ChildFields.class, "shared");

		assertThat(parent.compareTo(child)).isPositive();
		assertThat(child.compareTo(parent)).isNegative();
		assertThat(parentShared.compareTo(childShared)).isPositive();
		assertThat(childShared.compareTo(parentShared)).isNegative();
	}

	@Test
	void comparesFieldNamesWithinDeclaringClass() throws NoSuchFieldException {
		UniqueGroupMember first = member(ParentFields.class, "beta");
		UniqueGroupMember second = member(ParentFields.class, "zulu");

		assertThat(first.compareTo(second)).isNegative();
		assertThat(second.compareTo(first)).isPositive();
		assertThat(first.compareTo(member(ParentFields.class, "beta"))).isZero();
	}

	private static UniqueGroupMember member(Class<?> declaringClass, String fieldName) throws NoSuchFieldException {
		Field field = declaringClass.getDeclaredField(fieldName);
		return new UniqueGroupMember(field.getDeclaredAnnotation(UniqueGroup.class), field);
	}

	private static class ParentFields {
		@UniqueGroup(name = TEST_GROUP_NAME, order = 1)
		private String zulu;

		@UniqueGroup(name = TEST_GROUP_NAME, order = 1)
		private String beta;

		@UniqueGroup(name = TEST_GROUP_NAME, order = 1)
		private String shared;

		@UniqueGroup(name = TEST_GROUP_NAME, order = 2)
		private String alpha;
	}

	private static class ChildFields extends ParentFields {
		@UniqueGroup(name = TEST_GROUP_NAME, order = 1)
		private String zulu;

		@UniqueGroup(name = TEST_GROUP_NAME, order = 1)
		private String shared;
	}
}
