package ie.bitstep.mango.crypto.hmac;

import java.util.List;

final class CompoundUniqueValueCalculator {

	private CompoundUniqueValueCalculator() {
		throw new AssertionError();
	}

	static String calculate(List<String> values) {
		StringBuilder result = new StringBuilder();
		for (String value : values) {
			if (value != null) {
				validateSurrogates(value);
			}
			result.append(value == null ? "-1:" : value.length() + ":" + value);
		}
		return result.toString();
	}

	/**
	 * Rejects unpaired UTF-16 surrogates. Java's UTF-8 conversion replaces malformed surrogate sequences,
	 * so different invalid values could otherwise produce the same bytes and the same HMAC.
	 *
	 * @param value the value to validate
	 * @throws IllegalArgumentException if a high or low surrogate is not part of a valid pair
	 */
	private static void validateSurrogates(String value) {
		for (int i = 0; i < value.length(); i++) {
			char character = value.charAt(i);
			if (Character.isHighSurrogate(character)) {
				if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
					throw new IllegalArgumentException("Compound unique values must not contain unpaired UTF-16 surrogates");
				}
			} else if (Character.isLowSurrogate(character) && (i == 0 || !Character.isHighSurrogate(value.charAt(i - 1)))) {
				throw new IllegalArgumentException("Compound unique values must not contain unpaired UTF-16 surrogates");
			}
		}
	}
}
