package ie.bitstep.mango.crypto.hmac;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Constructor;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CompoundUniqueValueCalculatorTest {

	@Test
	void constructor() throws NoSuchMethodException {
		Constructor<CompoundUniqueValueCalculator> constructor = CompoundUniqueValueCalculator.class.getDeclaredConstructor();
		constructor.setAccessible(true);

		assertThatThrownBy(constructor::newInstance).hasCauseInstanceOf(AssertionError.class);
	}

	@Test
	void distinguishesValuesWithAmbiguousConcatenations() {
		assertThat(CompoundUniqueValueCalculator.calculate(List.of("ab", "c"))).isEqualTo("2:ab1:c");
		assertThat(CompoundUniqueValueCalculator.calculate(List.of("a", "bc"))).isEqualTo("1:a2:bc");
	}

	@Test
	void distinguishesNullEmptyAndLiteralNullInEachPosition() {
		assertThat(CompoundUniqueValueCalculator.calculate(Arrays.asList(null, ""))).isEqualTo("-1:0:");
		assertThat(CompoundUniqueValueCalculator.calculate(Arrays.asList("", null))).isEqualTo("0:-1:");
		assertThat(CompoundUniqueValueCalculator.calculate(List.of("null", ""))).isEqualTo("4:null0:");
	}

	@Test
	void retainsSeparatorsDigitsAndUtf16Lengths() {
		assertThat(CompoundUniqueValueCalculator.calculate(List.of("a,b", "c:d", "12", "\uD83D\uDE00")))
				.isEqualTo("3:a,b3:c:d2:122:\uD83D\uDE00");
	}

	@ParameterizedTest
	@ValueSource(strings = {"\uD800", "\uDC00", "\uD800a", "a\uDC00", "\uD800\uD800\uDC00", "\uD800\uDC00\uDC00"})
	void rejectsUnpairedSurrogatesBeforeUtf8EncodingCanReplaceThem(String value) {
		List<String> values = List.of(value);
		assertThatThrownBy(() -> CompoundUniqueValueCalculator.calculate(values))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Compound unique values must not contain unpaired UTF-16 surrogates");
	}

	@Test
	void acceptsAdjacentSurrogatePairs() {
		assertThat(CompoundUniqueValueCalculator.calculate(List.of("\uD83D\uDE00\uD83D\uDE00")))
				.isEqualTo("4:\uD83D\uDE00\uD83D\uDE00");
	}
}
