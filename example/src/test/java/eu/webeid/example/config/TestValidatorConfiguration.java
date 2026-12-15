// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.config;

import eu.webeid.security.exceptions.JceException;
import eu.webeid.security.validator.AuthTokenValidator;
import eu.webeid.security.validator.AuthTokenValidatorBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import javax.security.auth.x500.X500Principal;
import java.net.URI;
import java.util.List;

import static eu.webeid.example.config.ValidationConfiguration.ESTEID_TEST_DOCUMENT_POLICIES;

/**
 * Provides an {@link AuthTokenValidator} that does not call the real OCSP service.
 * <p>
 * Certificate trust validation is performed as usual, only the revocation check is replaced with a
 * no-op {@code CertificateRevocationChecker}.
 */
@TestConfiguration
public class TestValidatorConfiguration {

    @Bean
    @Primary
    AuthTokenValidator validatorWithoutOcspCall(ValidationConfiguration validationConfiguration,
                                               WebEidAuthTokenProperties authTokenProperties) throws JceException {
        AuthTokenValidatorBuilder authTokenValidatorBuilder = new AuthTokenValidatorBuilder()
            .withSiteOrigin(URI.create(authTokenProperties.validation().localOrigin()))
            .allowUnlistedIssuers(true)
            .withTrustedCertificateAuthorities(validationConfiguration.loadTrustedCACertificatesFromCerFiles())
            .withTrustedCertificateAuthorities(validationConfiguration.loadTrustedCACertificatesFromTrustStore(authTokenProperties))

            // Do not call the real OCSP service in tests.
            .withCertificateRevocationChecker((subjectCertificate, issuerCertificate) -> List.of());

        ESTEID_TEST_DOCUMENT_POLICIES.forEach(authTokenValidatorBuilder::withAllowedCertificatePolicies);

        return authTokenValidatorBuilder.build();
    }

}
