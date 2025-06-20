// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.certificate.CertificateLoader;
import eu.webeid.security.certificate.CertificateValidator;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.util.DateAndTime;
import eu.webeid.security.validator.AuthTokenSignatureValidator;
import eu.webeid.security.validator.AuthTokenValidationConfiguration;
import eu.webeid.security.validator.ValidationInfo;
import eu.webeid.security.validator.certvalidators.SubjectCertificatePolicyValidator;
import eu.webeid.security.validator.certvalidators.SubjectCertificatePurposeValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.CertStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Set;

class AuthTokenVersion1Validator implements AuthTokenVersionValidator {
    static final int SUPPORTED_EXACT_MAJOR_VERSION = 1;
    private static final int SUPPORTED_MINIMAL_MINOR_VERSION = 0;
    private static final Logger LOG = LoggerFactory.getLogger(AuthTokenVersion1Validator.class);
    private final SubjectCertificatePolicyValidator policyValidator;
    private final Set<TrustAnchor> trustedCACertificateAnchors;
    private final CertStore trustedCACertificateCertStore;
    private final AuthTokenSignatureValidator authTokenSignatureValidator;
    private final AuthTokenValidationConfiguration configuration;

    public AuthTokenVersion1Validator(
        SubjectCertificatePolicyValidator policyValidator,
        Set<TrustAnchor> trustedCACertificateAnchors,
        CertStore trustedCACertificateCertStore,
        AuthTokenSignatureValidator authTokenSignatureValidator,
        AuthTokenValidationConfiguration configuration
    ) {
        this.policyValidator = policyValidator;
        this.trustedCACertificateAnchors = trustedCACertificateAnchors;
        this.trustedCACertificateCertStore = trustedCACertificateCertStore;
        this.authTokenSignatureValidator = authTokenSignatureValidator;
        this.configuration = configuration;
    }

    @Override
    public boolean supports(String format) {
        return AuthTokenVersion.supports(format, SUPPORTED_EXACT_MAJOR_VERSION, SUPPORTED_MINIMAL_MINOR_VERSION);
    }

    @Override
    public ValidationInfo validate(WebEidAuthToken token, String currentChallengeNonce) throws AuthTokenException {
        if (AuthTokenVersion.supportsExactly(token.format(), SUPPORTED_EXACT_MAJOR_VERSION, SUPPORTED_MINIMAL_MINOR_VERSION) && token.unverifiedSigningCertificates() != null) {
            throw new AuthTokenParseException(
                "'unverifiedSigningCertificates' field is not allowed for format '" + token.format() + "'"
            );
        }

        if (token.unverifiedCertificate() == null || token.unverifiedCertificate().isEmpty()) {
            throw new AuthTokenParseException("'unverifiedCertificate' field is missing, null or empty");
        }

        final X509Certificate subjectCertificate = CertificateLoader.decodeCertificateFromBase64(token.unverifiedCertificate());

        SubjectCertificatePurposeValidator.validateCertificatePurpose(subjectCertificate);
        policyValidator.validateCertificatePolicies(subjectCertificate);

        // Use the clock instance so that the date can be mocked in tests.
        final Date now = DateAndTime.DefaultClock.getInstance().now();

        // Validate the certificate chain, validity, and revocation BEFORE verifying the
        // token signature. The certificate is attacker-controlled until validated;
        // verifying first lets an untrusted key drive expensive or unsafe crypto
        // (e.g., a huge RSA public exponent) that later rejection can't undo.
        final var revocationInfo = CertificateValidator.validateCertificateTrustAndRevocation(
            subjectCertificate, trustedCACertificateAnchors, trustedCACertificateCertStore,
            now, configuration.getRevocationMode(),
            configuration.getCertificateRevocationChecker(), configuration.getPkixRevocationChecker(),
            configuration.isPlatformOcspNonceEnabled());
        LOG.debug("Subject certificate is valid and signed by a trusted CA");

        // It is guaranteed that if the signature verification succeeds, then the origin and challenge
        // have been implicitly and correctly verified without the need to implement any additional checks.
        authTokenSignatureValidator.validate(
            token.algorithm(),
            token.signature(),
            subjectCertificate.getPublicKey(),
            currentChallengeNonce
        );

        return new ValidationInfo(subjectCertificate, revocationInfo);
    }
}
