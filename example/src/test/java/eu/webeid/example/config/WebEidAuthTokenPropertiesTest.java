// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.config;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WebEidAuthTokenPropertiesTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void whenValidationConfigurationIsMissing_thenValidationFails() {
        var properties = new WebEidAuthTokenProperties(null);

        assertThat(validator.validate(properties))
            .extracting(violation -> violation.getPropertyPath().toString())
            .containsExactly("validation");
    }

    @Test
    void whenNestedValidationConfigurationIsInvalid_thenValidationFails() {
        var properties = new WebEidAuthTokenProperties(
            new WebEidAuthTokenProperties.WebEidAuthTokenValidation("", null, null, null));

        assertThat(validator.validate(properties))
            .extracting(violation -> violation.getPropertyPath().toString())
            .containsExactlyInAnyOrder("validation.localOrigin", "validation.useDigiDoc4jProdConfiguration");
    }
}
