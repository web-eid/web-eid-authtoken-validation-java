// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.security;

import eu.webeid.security.authtoken.SupportedSignatureAlgorithm;
import eu.webeid.security.authtoken.UnverifiedSigningCertificate;
import eu.webeid.security.certificate.CertificateData;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

import java.io.Serial;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public class WebEidAuthentication extends PreAuthenticatedAuthenticationToken implements Authentication {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String idCode;
    private final String signingCertificate;
    private final List<SupportedSignatureAlgorithm> supportedSignatureAlgorithms;

    private WebEidAuthentication(String principalName, String idCode, String signingCertificate, List<SupportedSignatureAlgorithm> supportedSignatureAlgorithms, List<GrantedAuthority> authorities) {
        super(principalName, idCode, authorities);
        this.idCode = idCode;
        this.signingCertificate = signingCertificate;
        this.supportedSignatureAlgorithms = supportedSignatureAlgorithms != null
            ? new ArrayList<>(supportedSignatureAlgorithms)
            : null;
    }

    public static Authentication fromCertificate(X509Certificate userCertificate, @Nullable UnverifiedSigningCertificate signingCertificate, List<GrantedAuthority> authorities) throws CertificateEncodingException {
        final String principalName = getPrincipalNameFromCertificate(userCertificate);
        final String idCode = CertificateData.getSubjectIdCode(userCertificate)
            .orElseThrow(() -> new CertificateEncodingException("Certificate does not contain subject ID code"));
        return new WebEidAuthentication(
            principalName,
            idCode,
            signingCertificate != null ? signingCertificate.getCertificate() : null,
            signingCertificate != null ? signingCertificate.getSupportedSignatureAlgorithms() : null,
            authorities
        );
    }

    private static String getPrincipalNameFromCertificate(X509Certificate userCertificate) throws CertificateEncodingException {
        final Optional<String> givenName = CertificateData.getSubjectGivenName(userCertificate);
        final Optional<String> surname = CertificateData.getSubjectSurname(userCertificate);

        if (givenName.isPresent() && surname.isPresent()) {
            return givenName.get() + ' ' + surname.get();
        } else {
            // Organization certificates do not have given name and surname fields.
            return CertificateData.getSubjectCN(userCertificate)
                .orElseThrow(() -> new CertificateEncodingException("Certificate does not contain subject CN"));
        }
    }

    public String getIdCode() {
        return idCode;
    }

    public String getSigningCertificate() {
        return signingCertificate;
    }

    public List<SupportedSignatureAlgorithm> getSupportedSignatureAlgorithms() {
        return supportedSignatureAlgorithms;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof WebEidAuthentication that
                && super.equals(that)
                && Objects.equals(idCode, that.idCode);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), idCode);
    }
}
