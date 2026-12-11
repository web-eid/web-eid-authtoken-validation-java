// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class AuthTokenVersionTest {

    @ParameterizedTest
    @CsvSource({
        "web-eid:1,     1, 0, true",
        "web-eid:1.0,   1, 0, true",
        "web-eid:1.1,   1, 0, true",
        "web-eid:1.1,   1, 1, true",
        "web-eid:1.999, 1, 1, true",
        "web-eid:2.0,   2, 0, true",
        "web-eid:2.3,   2, 1, true",
        "web-eid:1.0,   1, 1, false",
        "web-eid:1,     1, 1, false",
        "web-eid:2,     1, 0, false",
        "web-eid:1.5,   2, 0, false",
        "web-eid:1.00,  1, 0, false",
        "web-eid:1.000, 1, 0, false",
        "web-eid:01,    1, 0, false",
        "web-eid:1.,    1, 0, false",
        "web-eid:1.1.0, 1, 0, false",
        "web-eid:0.9,   1, 0, false",
        "webauthn:1,    1, 0, false"
    })
    void whenFormatMatchesRequiredMajorAndAtLeastRequiredMinor_thenSupportsReturnsExpected(
        String format, int requiredMajorVersion, int requiredMinorVersion, boolean expected) {
        assertThat(AuthTokenVersion.supports(format, requiredMajorVersion, requiredMinorVersion)).isEqualTo(expected);
    }

    @Test
    void whenFormatIsNull_thenSupportsReturnsFalse() {
        assertThat(AuthTokenVersion.supports(null, 1, 0)).isFalse();
    }

    @ParameterizedTest
    @CsvSource({
        "web-eid:1,     1, 0, true",
        "web-eid:1.0,   1, 0, true",
        "web-eid:1.1,   1, 1, true",
        "web-eid:2.0,   2, 0, true",
        "web-eid:1.1,   1, 0, false",
        "web-eid:1.2,   1, 1, false",
        "web-eid:1.0,   1, 1, false",
        "web-eid:1,     2, 0, false",
        "web-eid:1.00,  1, 0, false",
        "web-eid:01,    1, 0, false",
        "webauthn:1,    1, 0, false"
    })
    void whenFormatMatchesRequiredMajorAndExactMinor_thenSupportsExactlyReturnsExpected(
        String format, int requiredMajorVersion, int requiredMinorVersion, boolean expected) {
        assertThat(AuthTokenVersion.supportsExactly(format, requiredMajorVersion, requiredMinorVersion)).isEqualTo(expected);
    }

    @Test
    void whenFormatIsNull_thenSupportsExactlyReturnsFalse() {
        assertThat(AuthTokenVersion.supportsExactly(null, 1, 0)).isFalse();
    }
}
