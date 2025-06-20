// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.certificate.CertificateValidator;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.exceptions.JceException;
import eu.webeid.security.validator.AuthTokenSignatureValidator;
import eu.webeid.security.validator.AuthTokenValidationConfiguration;
import eu.webeid.security.validator.certvalidators.SubjectCertificatePolicyValidator;

import java.security.cert.CertStore;
import java.security.cert.TrustAnchor;
import java.util.List;
import java.util.Set;

public final class AuthTokenVersionValidatorFactory {
    private final List<AuthTokenVersionValidator> validators;

    AuthTokenVersionValidatorFactory(List<AuthTokenVersionValidator> validators) {
        this.validators = validators;
    }

    boolean supports(String format) {
        return validators.stream().anyMatch(v -> v.supports(format));
    }

    public AuthTokenVersionValidator getValidatorFor(String format) throws AuthTokenParseException {
        return validators.stream()
                .filter(v -> v.supports(format))
                .findFirst()
                .orElseThrow(() -> new AuthTokenParseException(
                        "Token format version '" + format + "' is currently not supported"));
    }

    public static AuthTokenVersionValidatorFactory create(AuthTokenValidationConfiguration configuration) throws JceException {
        // Copy the configuration object to make AuthTokenVersionValidatorFactory immutable and thread-safe.
        final AuthTokenValidationConfiguration validationConfig = configuration.copy();

        // Cache the trust anchors and certificate store for certificate path validation.
        final Set<TrustAnchor> trustedCACertificateAnchors = CertificateValidator.buildTrustAnchorsFromCertificates(validationConfig.getTrustedCACertificates());
        final CertStore trustedCACertificateCertStore = CertificateValidator.buildCertStoreFromCertificates(validationConfig.getTrustedCACertificates());

        final SubjectCertificatePolicyValidator policyValidator = new SubjectCertificatePolicyValidator(
                validationConfig.getAllowedSubjectCertificatePolicies(),
                validationConfig.getDisallowedSubjectCertificatePolicies(),
                validationConfig.allowUnlistedIssuers());

        final AuthTokenSignatureValidator authTokenSignatureValidator =
                new AuthTokenSignatureValidator(validationConfig.getSiteOrigin());

        return new AuthTokenVersionValidatorFactory(List.of(
                new AuthTokenVersion11Validator(
                        policyValidator,
                        trustedCACertificateAnchors,
                        trustedCACertificateCertStore,
                        authTokenSignatureValidator,
                        validationConfig
                ),
                new AuthTokenVersion1Validator(
                        policyValidator,
                        trustedCACertificateAnchors,
                        trustedCACertificateCertStore,
                        authTokenSignatureValidator,
                        validationConfig
                )
        ));
    }
}
