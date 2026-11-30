package eu.webeid.ocsp.service;

import java.time.Duration;

public interface FallbackOcspService extends OcspService {
    Duration getMaxThisUpdateAge();

    Duration getMaxNextUpdateAge();

    FallbackOcspService getNextFallback();
}
