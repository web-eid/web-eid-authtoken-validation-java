// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.authtoken.UnverifiedSigningCertificate;
import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.validator.AuthTokenSignatureValidator;
import eu.webeid.security.validator.AuthTokenValidationConfiguration;
import eu.webeid.security.validator.certvalidators.SubjectCertificatePolicyValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.cert.CertStore;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthTokenVersion1ValidatorTest {

    private final SubjectCertificatePolicyValidator policyValidator = mock(SubjectCertificatePolicyValidator.class);
    private final AuthTokenSignatureValidator signatureValidator = mock(AuthTokenSignatureValidator.class);
    private final AuthTokenValidationConfiguration config = mock(AuthTokenValidationConfiguration.class);

    private final AuthTokenVersion1Validator validator = new AuthTokenVersion1Validator(
        policyValidator,
        Set.of(),
        mock(CertStore.class),
        signatureValidator,
        config
    );

    @ParameterizedTest
    @ValueSource(strings = {"web-eid:1", "web-eid:1.0", "web-eid:1.1", "web-eid:1.2", "web-eid:1.10", "web-eid:1.999"})
    void whenFormatIsValidMajorV1Format_thenSupportsReturnsTrue(String format) {
        assertThat(validator.supports(format)).isTrue();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"web-eid", "web-eid:1.", "web-eid:1.0TEST", "web-eid:1.00", "web-eid:1.000", "web-eid:01", "web-eid:1.1.0", "web-eid:0.9", "web-eid:2", "webauthn:1"})
    void whenFormatIsNullEmptyOrMalformedOrNotV1_thenSupportsReturnsFalse(String format) {
        assertThat(validator.supports(format)).isFalse();
    }

    @Test
    void whenUnverifiedCertificateMissing_thenValidationFails() {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1");
        when(token.unverifiedSigningCertificates()).thenReturn(null);
        when(token.unverifiedCertificate()).thenReturn(null);

        assertThatThrownBy(() -> validator.validate(token, "nonce"))
            .isInstanceOf(AuthTokenParseException.class)
            .hasMessageContaining("'unverifiedCertificate' field is missing");
    }

    @Test
    void whenUnverifiedSigningCertificatesPresentForV1_thenValidationFails() {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1");
        when(token.unverifiedSigningCertificates()).thenReturn(List.of(mock(UnverifiedSigningCertificate.class)));

        assertThatThrownBy(() -> validator.validate(token, "nonce"))
            .isInstanceOf(AuthTokenParseException.class)
            .hasMessageContaining("'unverifiedSigningCertificates' field is not allowed for format 'web-eid:1'");
    }
}
