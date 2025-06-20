// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.security.authtoken;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = true)
public record WebEidAuthToken(
        String unverifiedCertificate,
        String signature,
        String algorithm,
        String format,
        List<UnverifiedSigningCertificate> unverifiedSigningCertificates
) {
    public WebEidAuthToken(String unverifiedCertificate, String signature, String algorithm, String format) {
        this(unverifiedCertificate, signature, algorithm, format, null);
    }
}
