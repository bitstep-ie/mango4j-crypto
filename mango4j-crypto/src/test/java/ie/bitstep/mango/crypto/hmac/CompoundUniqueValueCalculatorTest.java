package ie.bitstep.mango.crypto.hmac;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CompoundUniqueValueCalculatorTest {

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

	@Test
	void rejectsUnpairedSurrogatesBeforeUtf8EncodingCanReplaceThem() {
		for (String value : List.of("\uD800", "\uDC00", "\uD800a")) {
			assertThatThrownBy(() -> CompoundUniqueValueCalculator.calculate(List.of(value)))
					.isInstanceOf(IllegalArgumentException.class)
					.hasMessage("Compound unique values must not contain unpaired UTF-16 surrogates");
		}
	}
}
