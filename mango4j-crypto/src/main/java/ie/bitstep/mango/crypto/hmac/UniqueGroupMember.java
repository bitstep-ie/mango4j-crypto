package ie.bitstep.mango.crypto.hmac;

import ie.bitstep.mango.crypto.annotations.UniqueGroup;

import java.lang.reflect.Field;

/**
 * Represents a field's membership within a unique group and its ordering.
 *
 * @param uniqueGroup the unique group annotation
 * @param field       the field participating in the group
 */
record UniqueGroupMember(UniqueGroup uniqueGroup, Field field) implements Comparable<UniqueGroupMember> {

	/**
	 * Compares members by their unique group order. If order is equal we compare the declaring class name and then the field name to ensure a consistent ordering.
	 * Otherwise, the order of members in a unique group could be non-deterministic with same order values overwriting the
	 * previous ones in a set, which could lead to inconsistent behavior in HMAC generation and verification. We compare class names because
	 * subclasses can have fields with the same name as their superclasses, and we want to ensure that the comparison is consistent across different classes.
	 *
	 * @param o the other member
	 * @return comparison result by order
	 */
	@Override
	public int compareTo(UniqueGroupMember o) {
		int orderComparison = Integer.compare(this.uniqueGroup.order(), o.uniqueGroup.order());
		if (orderComparison != 0) {
			return orderComparison;
		}
		int declaringClassComparison = this.field.getDeclaringClass().getName()
				.compareTo(o.field.getDeclaringClass().getName());
		if (declaringClassComparison != 0) {
			return declaringClassComparison;
		}
		return this.field.getName().compareTo(o.field.getName());
	}
}
