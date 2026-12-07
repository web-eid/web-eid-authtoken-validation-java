// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.ocsp.service;

import java.security.cert.X509Certificate;
import java.time.Duration;

public interface FallbackOcspService extends OcspService {
    X509Certificate getIssuerCertificate();

    Duration getMaxThisUpdateAge();

    Duration getMaxNextUpdateAge();

    FallbackOcspService getNextFallback();
}
