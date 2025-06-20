// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.security;

import eu.webeid.example.config.WebEidMobileProperties;
import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.challenge.ChallengeNonceStore;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.exceptions.UserCertificateDisallowedPolicyException;
import eu.webeid.security.validator.AuthTokenValidator;
import eu.webeid.security.validator.ValidationInfo;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.util.CollectionUtils;

import javax.security.auth.x500.X500Principal;
import java.security.cert.CertificateEncodingException;
import java.util.List;

/**
 * Validates the Web eID authentication token supplied in AuthTokenDTO.
 */
@Component
public class WebEidAuthenticationProvider implements AuthenticationProvider {
    public static final String ROLE_USER = "ROLE_USER";
    private static final GrantedAuthority USER_ROLE = new SimpleGrantedAuthority(ROLE_USER);

    private static final Logger LOG = LoggerFactory.getLogger(WebEidAuthenticationProvider.class);

    private final AuthTokenValidator tokenValidator;
    private final ChallengeNonceStore challengeNonceStore;
    private final boolean requireSigningCert;

    public WebEidAuthenticationProvider(AuthTokenValidator tokenValidator, ChallengeNonceStore challengeNonceStore, WebEidMobileProperties webEidMobileProperties) {
        this.tokenValidator = tokenValidator;
        this.challengeNonceStore = challengeNonceStore;
        this.requireSigningCert = webEidMobileProperties.requestSigningCert();
    }

    @Override
    public Authentication authenticate(Authentication auth) throws AuthenticationException {
        LOG.info("authenticate(): {}", auth);

        if (!(auth.getCredentials() instanceof WebEidAuthToken authToken)) {
            throw new AuthenticationServiceException("Authentication token is missing");
        }

        final List<GrantedAuthority> authorities = List.of(USER_ROLE);

        try {
            final String nonce = challengeNonceStore.getAndRemove().getBase64EncodedNonce();
            final ValidationInfo validationInfo = tokenValidator.validate(authToken, nonce);
            final var signingCertificate = requireSigningCert && !CollectionUtils.isEmpty(authToken.unverifiedSigningCertificates())
                ? authToken.unverifiedSigningCertificates().getFirst() // NOTE: Handling multiple signing certificates is out of scope of this example.
                : null;
            return WebEidAuthentication.fromCertificate(validationInfo.subjectCertificate(), signingCertificate, authorities);
        } catch (UserCertificateDisallowedPolicyException e) {
            logAllowedCertificatePolicyConfiguration(e);
            throw new AuthenticationServiceException("Web eID token validation failed", e);
        } catch (AuthTokenException e) {
            throw new AuthenticationServiceException("Web eID token validation failed", e);
        } catch (CertificateEncodingException e) {
            throw new AuthenticationServiceException("Web eID token has incorrect certificate subject fields", e);
        }
    }

    private static void logAllowedCertificatePolicyConfiguration(
            UserCertificateDisallowedPolicyException exception) {
        exception.getCertificateIssuer().ifPresent(issuer -> LOG.warn(
            "Certificate policy allow-list rejected an unverified certificate. " +
                "If this issuer is intentionally supported and its CA is trusted, configure it with " +
                "AuthTokenValidatorBuilder.withAllowedCertificatePolicies(...). " +
                "issuerRFC2253='{}', certificatePolicyOids={}",
            issuer.getName(X500Principal.RFC2253),
            exception.getCertificatePolicies().stream()
                .map(ASN1ObjectIdentifier::getId)
                .sorted()
                .toList()
        ));
    }

    @Override
    public boolean supports(Class<?> authentication) {
        LOG.info("supports(): {}", authentication);
        return PreAuthenticatedAuthenticationToken.class.equals(authentication);
    }

}
