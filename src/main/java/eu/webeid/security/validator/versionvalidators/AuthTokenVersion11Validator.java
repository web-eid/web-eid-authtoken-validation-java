// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.authtoken.SupportedSignatureAlgorithm;
import eu.webeid.security.authtoken.UnverifiedSigningCertificate;
import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.certificate.CertificateLoader;
import eu.webeid.security.certificate.CertificateValidator;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.exceptions.CertificateDecodingException;
import eu.webeid.security.util.DateAndTime;
import eu.webeid.security.validator.AuthTokenSignatureValidator;
import eu.webeid.security.validator.AuthTokenValidationConfiguration;
import eu.webeid.security.validator.ValidationInfo;
import eu.webeid.security.validator.certvalidators.SubjectCertificatePolicyValidator;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.RFC4519Style;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;

import javax.security.auth.x500.X500Principal;
import java.security.cert.CertStore;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static eu.webeid.security.util.Strings.isNullOrEmpty;

class AuthTokenVersion11Validator extends AuthTokenVersion1Validator implements AuthTokenVersionValidator {

    private static final int SUPPORTED_MINIMAL_MINOR_VERSION = 1;
    private static final Set<String> SUPPORTED_SIGNING_CRYPTO_ALGORITHMS = Set.of("ECC", "RSA");
    private static final Set<String> SUPPORTED_SIGNING_PADDING_SCHEMES = Set.of("NONE", "PKCS1.5", "PSS");
    private static final Set<String> SUPPORTED_SIGNING_HASH_FUNCTIONS = Set.of(
        "SHA-224", "SHA-256", "SHA-384", "SHA-512",
        "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"
    );
    private static final int KEY_USAGE_NON_REPUDIATION = 1;

    private final Set<TrustAnchor> trustedCACertificateAnchors;
    private final CertStore trustedCACertificateCertStore;
    private final AuthTokenValidationConfiguration configuration;

    public AuthTokenVersion11Validator(
        SubjectCertificatePolicyValidator policyValidator,
        Set<TrustAnchor> trustedCACertificateAnchors,
        CertStore trustedCACertificateCertStore,
        AuthTokenSignatureValidator authTokenSignatureValidator,
        AuthTokenValidationConfiguration configuration
    ) {
        super(
            policyValidator,
            trustedCACertificateAnchors,
            trustedCACertificateCertStore,
            authTokenSignatureValidator,
            configuration
        );
        this.trustedCACertificateAnchors = trustedCACertificateAnchors;
        this.trustedCACertificateCertStore = trustedCACertificateCertStore;
        this.configuration = configuration;
    }

    @Override
    public boolean supports(String format) {
        return AuthTokenVersion.supports(format, SUPPORTED_EXACT_MAJOR_VERSION, SUPPORTED_MINIMAL_MINOR_VERSION);
    }

    @Override
    public ValidationInfo validate(WebEidAuthToken token, String currentChallengeNonce) throws AuthTokenException {
        final ValidationInfo validationInfo = validateV1(token, currentChallengeNonce);
        final X509Certificate subjectCertificate = validationInfo.subjectCertificate();
        final List<X509Certificate> signingCertificates = validateSigningCertificates(token);
        for (X509Certificate signingCertificate : signingCertificates) {
            validateSameSubject(subjectCertificate, signingCertificate);
            validateSameIssuer(subjectCertificate, signingCertificate);
            validateSigningCertificateValidity(signingCertificate);
            validateKeyUsage(signingCertificate);
            validateSigningCertificateTrustAndRevocation(signingCertificate);
        }

        return validationInfo;
    }

    private static void validateSupportedSignatureAlgorithms(UnverifiedSigningCertificate cert) throws AuthTokenParseException {
        List<SupportedSignatureAlgorithm> algorithms = cert.getSupportedSignatureAlgorithms();

        if (algorithms == null || algorithms.isEmpty()) {
            throw new AuthTokenParseException("'supportedSignatureAlgorithms' field is missing");
        }

        boolean hasInvalid = algorithms.stream().anyMatch(algorithm ->
            algorithm == null ||
                algorithm.getCryptoAlgorithm() == null ||
                algorithm.getHashFunction() == null ||
                algorithm.getPaddingScheme() == null ||
                !SUPPORTED_SIGNING_CRYPTO_ALGORITHMS.contains(algorithm.getCryptoAlgorithm()) ||
                !SUPPORTED_SIGNING_HASH_FUNCTIONS.contains(algorithm.getHashFunction()) ||
                !SUPPORTED_SIGNING_PADDING_SCHEMES.contains(algorithm.getPaddingScheme())
        );

        if (hasInvalid) {
            throw new AuthTokenParseException("Unsupported signature algorithm");
        }
    }

    private static List<X509Certificate> validateSigningCertificates(WebEidAuthToken token) throws AuthTokenParseException, CertificateDecodingException {
        List<UnverifiedSigningCertificate> signingCertificates = token.unverifiedSigningCertificates();

        if (signingCertificates == null || signingCertificates.isEmpty()) {
            throw new AuthTokenParseException("'unverifiedSigningCertificates' field is missing, null or empty for format '" + token.format() + "'");
        }

        List<X509Certificate> result = new ArrayList<>();

        for (UnverifiedSigningCertificate certificate : signingCertificates) {
            if (certificate == null || isNullOrEmpty(certificate.getCertificate())) {
                throw new AuthTokenParseException("'unverifiedSigningCertificates' contains a null or empty entry for format '" + token.format() + "'");
            }
            validateSupportedSignatureAlgorithms(certificate);
            result.add(CertificateLoader.decodeCertificateFromBase64(certificate.getCertificate()));
        }

        return result;
    }

    private static void validateSameSubject(X509Certificate subjectCertificate, X509Certificate signingCertificate)
        throws AuthTokenParseException {
        if (!subjectAndSigningCertificateSubjectsMatch(
            subjectCertificate.getSubjectX500Principal(),
            signingCertificate.getSubjectX500Principal())) {
            throw new AuthTokenParseException("Signing certificate subject does not match authentication certificate subject");
        }
    }

    private static void validateSameIssuer(X509Certificate subjectCertificate, X509Certificate signingCertificate)
        throws AuthTokenParseException {
        byte[] subjectCertificateAuthorityKeyIdentifier = getAuthorityKeyIdentifier(subjectCertificate);
        byte[] signingCertificateAuthorityKeyIdentifier = getAuthorityKeyIdentifier(signingCertificate);

        if (subjectCertificateAuthorityKeyIdentifier.length == 0
            || signingCertificateAuthorityKeyIdentifier.length == 0
            || !Arrays.equals(subjectCertificateAuthorityKeyIdentifier, signingCertificateAuthorityKeyIdentifier)) {
            throw new AuthTokenParseException(
                "Signing certificate is not issued by the same issuing authority as the authentication certificate");
        }
    }

    private static void validateSigningCertificateValidity(X509Certificate signingCertificate)
            throws AuthTokenParseException {
        try {
            signingCertificate.checkValidity();
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            throw new AuthTokenParseException("Signing certificate is not valid: " + e.getMessage(), e);
        }
    }

    private static void validateKeyUsage(X509Certificate signingCertificate)
            throws AuthTokenParseException {
        boolean[] keyUsage = signingCertificate.getKeyUsage();
        if (keyUsage == null || keyUsage.length <= KEY_USAGE_NON_REPUDIATION || !keyUsage[KEY_USAGE_NON_REPUDIATION]) {
            throw new AuthTokenParseException("Signing certificate key usage extension missing or does not contain non-repudiation bit required for digital signatures");
        }
    }

    private void validateSigningCertificateTrustAndRevocation(X509Certificate signingCertificate)
            throws AuthTokenParseException {
        try {
            CertificateValidator.validateCertificateTrustAndRevocation(
                signingCertificate,
                trustedCACertificateAnchors,
                trustedCACertificateCertStore,
                DateAndTime.DefaultClock.getInstance().now(),
                configuration.getRevocationMode(),
                configuration.getCertificateRevocationChecker(),
                configuration.getPkixRevocationChecker(),
                configuration.isPlatformOcspNonceEnabled()
            );
        } catch (Exception e) {
            throw new AuthTokenParseException("Signing certificate trust or revocation validation failed", e);
        }
    }

    private static boolean subjectAndSigningCertificateSubjectsMatch(
        X500Principal authenticationCertificateSubject,
        X500Principal signingCertificateSubject) {
        X500Name authName = X500Name.getInstance(RFC4519Style.INSTANCE, authenticationCertificateSubject.getEncoded());
        X500Name signName = X500Name.getInstance(RFC4519Style.INSTANCE, signingCertificateSubject.getEncoded());
        return authName.equals(signName);
    }

    private static byte[] getAuthorityKeyIdentifier(X509Certificate certificate) throws AuthTokenParseException {
        try {
            byte[] authorityKeyIdentifierExtension = certificate.getExtensionValue(Extension.authorityKeyIdentifier.getId());
            if (authorityKeyIdentifierExtension == null) {
                return new byte[0];
            }
            AuthorityKeyIdentifier authorityKeyIdentifier =
                AuthorityKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(authorityKeyIdentifierExtension));
            return authorityKeyIdentifier.getKeyIdentifier();
        } catch (Exception e) {
            throw new AuthTokenParseException("Failed to parse Authority Key Identifier", e);
        }
    }

    protected ValidationInfo validateV1(WebEidAuthToken token, String currentChallengeNonce) throws AuthTokenException {
        return super.validate(token, currentChallengeNonce);
    }
}
