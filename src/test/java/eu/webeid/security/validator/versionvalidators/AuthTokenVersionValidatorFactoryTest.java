// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.exceptions.AuthTokenParseException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthTokenVersionValidatorFactoryTest {

    @Test
    void whenValidatorSupportsFormat_thenSupportsReturnsTrue() {
        AuthTokenVersionValidator v11 = mock(AuthTokenVersionValidator.class);
        when(v11.supports("web-eid:1.1")).thenReturn(true);

        AuthTokenVersionValidatorFactory factory = new AuthTokenVersionValidatorFactory(List.of(v11));

        assertThat(factory.supports("web-eid:1.1")).isTrue();
    }

    @Test
    void whenValidatorDoesNotSupportFormat_thenSupportsReturnsFalse() {
        AuthTokenVersionValidator v11 = mock(AuthTokenVersionValidator.class);
        when(v11.supports("web-eid:1.1")).thenReturn(false);

        AuthTokenVersionValidatorFactory factory = new AuthTokenVersionValidatorFactory(List.of(v11));

        assertThat(factory.supports("web-eid:2")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"web-eid:0.9", "web-eid:2", "foo", "1", "web-eid"})
    void whenUnsupportedFormat_thenGetValidatorForThrows(String format) {
        AuthTokenVersionValidatorFactory factory = new AuthTokenVersionValidatorFactory(List.of());
        assertThatThrownBy(() -> factory.getValidatorFor(format))
            .isInstanceOf(AuthTokenParseException.class)
            .hasMessage("Token format version '" + format + "' is currently not supported");
    }

    @Test
    void whenMultipleValidatorsAndFirstIsV11_thenGetValidatorForReturnsV11() throws AuthTokenParseException {
        AuthTokenVersionValidator v11 = mock(AuthTokenVersionValidator.class);
        when(v11.supports("web-eid:1.1")).thenReturn(true);

        AuthTokenVersionValidator v1 = mock(AuthTokenVersionValidator.class);
        when(v1.supports("web-eid:1")).thenReturn(true);

        AuthTokenVersionValidatorFactory factory = new AuthTokenVersionValidatorFactory(List.of(v11, v1));

        AuthTokenVersionValidator chosen = factory.getValidatorFor("web-eid:1.1");

        assertThat(chosen).isSameAs(v11);
    }

    @Test
    void whenFormatIsBaseV1_thenGetValidatorForReturnsV1() throws AuthTokenParseException {
        AuthTokenVersionValidator v11 = mock(AuthTokenVersionValidator.class);
        when(v11.supports("web-eid:1.1")).thenReturn(true);

        AuthTokenVersionValidator v1 = mock(AuthTokenVersionValidator.class);
        when(v1.supports("web-eid:1")).thenReturn(true);

        AuthTokenVersionValidatorFactory factory = new AuthTokenVersionValidatorFactory(List.of(v11, v1));

        AuthTokenVersionValidator chosen = factory.getValidatorFor("web-eid:1");

        assertThat(chosen).isSameAs(v1);
    }
}
