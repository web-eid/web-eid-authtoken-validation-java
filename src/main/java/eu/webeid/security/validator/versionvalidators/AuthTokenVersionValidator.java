// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator.versionvalidators;

import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.certificate.CertificateData;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.util.Strings;
import eu.webeid.security.validator.ValidationInfo;


public interface AuthTokenVersionValidator {
    /**
     * Returns whether this validator supports validation of the given token format.
     *
     * @param format the format string from the Web eID authentication token (e.g. "web-eid:1.0", "web-eid:1.1")
     * @return true if this validator can handle the given format, false otherwise
     */
    boolean supports(String format);

    /**
     * Validates the Web eID authentication token signed by the subject and returns
     * the validated subject certificate and revocation information.
     * <p>
     * See {@link CertificateData} and {@link Strings} for convenience methods for retrieving user
     * information from the certificate.
     *
     * @param authToken the Web eID authentication token
     * @param currentChallengeNonce the challenge nonce that is associated with the authentication token
     * @return the validation result
     * @throws AuthTokenException when validation fails
     */
    ValidationInfo validate(WebEidAuthToken authToken, String currentChallengeNonce) throws AuthTokenException;
}
