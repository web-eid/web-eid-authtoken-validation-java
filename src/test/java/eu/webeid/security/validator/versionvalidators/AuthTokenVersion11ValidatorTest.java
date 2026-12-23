// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.authtoken.SupportedSignatureAlgorithm;
import eu.webeid.security.authtoken.UnverifiedSigningCertificate;
import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.certificate.CertificateLoader;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.validator.AuthTokenSignatureValidator;
import eu.webeid.security.validator.AuthTokenValidationConfiguration;
import eu.webeid.security.validator.ValidationInfo;
import eu.webeid.security.validator.certvalidators.SubjectCertificatePolicyValidator;
import org.bouncycastle.asn1.x509.Extension;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import javax.security.auth.x500.X500Principal;
import java.security.cert.CertStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

class AuthTokenVersion11ValidatorTest {

    private AuthTokenVersion11Validator validator;

    @BeforeEach
    void setUp() {
        SubjectCertificatePolicyValidator policyValidator = mock(SubjectCertificatePolicyValidator.class);
        Set<TrustAnchor> trustAnchors = Collections.emptySet();
        CertStore certStore = mock(CertStore.class);
        AuthTokenSignatureValidator signatureValidator = mock(AuthTokenSignatureValidator.class);
        AuthTokenValidationConfiguration config = mock(AuthTokenValidationConfiguration.class);

        validator = new AuthTokenVersion11Validator(
            policyValidator,
            trustAnchors,
            certStore,
            signatureValidator,
            config
        );
    }

    @ParameterizedTest
    @ValueSource(strings = {"web-eid:1.1", "web-eid:1.2", "web-eid:1.10", "web-eid:1.999"})
    void whenFormatIsV11OrHigherMinorVersion_thenSupportsReturnsTrue(String format) {
        assertThat(validator.supports(format)).isTrue();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"web-eid:1", "web-eid:1.0", "web-eid:1.", "web-eid:1.0TEST", "web-eid:1.00", "web-eid:1.1.0", "web-eid:2", "web-eid:0.9", "webauthn:1.1"})
    void whenFormatIsNullEmptyMinorVersion0NonCanonicalOrMalformed_thenSupportsReturnsFalse(String format) {
        assertThat(validator.supports(format)).isFalse();
    }

    @Test
    void whenUnverifiedSigningCertificatesMissing_thenValidationFails() throws Exception {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1.1");
        when(token.unverifiedSigningCertificates()).thenReturn(null);

        AuthTokenVersion11Validator spyValidator = Mockito.spy(validator);
        doReturn(new ValidationInfo(mock(X509Certificate.class), List.of())).when(spyValidator).validateV1(any(), any());

        assertThatThrownBy(() -> spyValidator.validate(token, "nonce"))
            .isInstanceOf(AuthTokenParseException.class)
            .hasMessage("'unverifiedSigningCertificates' field is missing, null or empty for format 'web-eid:1.1'");
    }

    @Test
    void whenUnverifiedSigningCertificatesContainsNullEntry_thenValidationFails() throws Exception {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1.1");
        when(token.unverifiedSigningCertificates()).thenReturn(Collections.singletonList(null));

        AuthTokenVersion11Validator spyValidator = Mockito.spy(validator);
        doReturn(new ValidationInfo(mock(X509Certificate.class), List.of())).when(spyValidator).validateV1(any(), any());

        assertThatThrownBy(() -> spyValidator.validate(token, "nonce"))
            .isInstanceOf(AuthTokenParseException.class)
            .hasMessage("'unverifiedSigningCertificates' contains a null or empty entry for format 'web-eid:1.1'");
    }

    @Test
    void whenUnverifiedSigningCertificateValueMissing_thenValidationFails() throws Exception {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1.1");
        when(token.unverifiedSigningCertificates()).thenReturn(Collections.singletonList(new UnverifiedSigningCertificate()));

        AuthTokenVersion11Validator spyValidator = Mockito.spy(validator);
        doReturn(new ValidationInfo(mock(X509Certificate.class), List.of())).when(spyValidator).validateV1(any(), any());

        assertThatThrownBy(() -> spyValidator.validate(token, "nonce"))
            .isInstanceOf(AuthTokenParseException.class)
            .hasMessage("'unverifiedSigningCertificates' contains a null or empty entry for format 'web-eid:1.1'");
    }

    @Test
    void whenSupportedSignatureAlgorithmsMissing_thenValidationFails() throws Exception {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1.1");

        UnverifiedSigningCertificate certificate = new UnverifiedSigningCertificate();
        certificate.setCertificate("abc");
        certificate.setSupportedSignatureAlgorithms(null);

        when(token.unverifiedSigningCertificates()).thenReturn(Collections.singletonList(certificate));

        AuthTokenVersion11Validator spyValidator = Mockito.spy(validator);
        doReturn(new ValidationInfo(mock(X509Certificate.class), List.of())).when(spyValidator).validateV1(any(), any());

        try (MockedStatic<CertificateLoader> mocked = mockStatic(CertificateLoader.class)) {
            mocked.when(() -> CertificateLoader.decodeCertificateFromBase64("abc"))
                .thenReturn(mock(X509Certificate.class));

            assertThatThrownBy(() -> spyValidator.validate(token, "nonce"))
                .isInstanceOf(AuthTokenParseException.class)
                .hasMessage("'supportedSignatureAlgorithms' field is missing");
        }
    }

    @Test
    void whenSigningCertificateTrustValidationFails_thenValidationFails() throws Exception {
        WebEidAuthToken token = mock(WebEidAuthToken.class);
        when(token.format()).thenReturn("web-eid:1.1");

        SupportedSignatureAlgorithm algorithm = new SupportedSignatureAlgorithm();
        algorithm.setCryptoAlgorithm("RSA");
        algorithm.setHashFunction("SHA-256");
        algorithm.setPaddingScheme("PKCS1.5");

        UnverifiedSigningCertificate certificate = new UnverifiedSigningCertificate();
        certificate.setCertificate("abc");
        certificate.setSupportedSignatureAlgorithms(Collections.singletonList(algorithm));

        when(token.unverifiedSigningCertificates()).thenReturn(Collections.singletonList(certificate));

        X500Principal subject = new X500Principal("CN=TEST");
        byte[] authorityKeyIdentifier = new byte[] {
            0x04, 0x18, 0x30, 0x16, (byte) 0x80, 0x14,
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
            11, 12, 13, 14, 15, 16, 17, 18, 19, 20
        };

        X509Certificate subjectCertificate = mock(X509Certificate.class);
        when(subjectCertificate.getSubjectX500Principal()).thenReturn(subject);
        when(subjectCertificate.getExtensionValue(Extension.authorityKeyIdentifier.getId()))
            .thenReturn(authorityKeyIdentifier);

        X509Certificate signingCertificate = mock(X509Certificate.class);
        when(signingCertificate.getSubjectX500Principal()).thenReturn(subject);
        when(signingCertificate.getExtensionValue(Extension.authorityKeyIdentifier.getId()))
            .thenReturn(authorityKeyIdentifier);
        when(signingCertificate.getKeyUsage()).thenReturn(new boolean[] {false, true});

        AuthTokenVersion11Validator spyValidator = Mockito.spy(validator);
        doReturn(new ValidationInfo(subjectCertificate, List.of())).when(spyValidator).validateV1(any(), any());

        try (MockedStatic<CertificateLoader> mocked = mockStatic(CertificateLoader.class)) {
            mocked.when(() -> CertificateLoader.decodeCertificateFromBase64("abc"))
                .thenReturn(signingCertificate);

            assertThatThrownBy(() -> spyValidator.validate(token, "nonce"))
                .isInstanceOf(AuthTokenParseException.class)
                .hasMessage("Signing certificate trust or revocation validation failed");
        }
    }
}
