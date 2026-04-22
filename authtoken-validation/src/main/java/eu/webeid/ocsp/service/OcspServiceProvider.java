// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.ocsp.service;

import eu.webeid.security.exceptions.AuthTokenException;

import java.security.cert.X509Certificate;

public interface OcspServiceProvider {
    OcspService getService(X509Certificate certificate, X509Certificate issuerCertificate) throws AuthTokenException;
}
