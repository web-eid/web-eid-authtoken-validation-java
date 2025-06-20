// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.security.validator;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.exceptions.JceException;
import eu.webeid.security.validator.versionvalidators.AuthTokenVersionValidatorFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Objects;

/**
 * Provides the default implementation of {@link AuthTokenValidator}.
 */
final class AuthTokenValidatorManager implements AuthTokenValidator {

    private static final Logger LOG = LoggerFactory.getLogger(AuthTokenValidatorManager.class);

    private final AuthTokenVersionValidatorFactory tokenValidatorFactory;

    // Use human-readable meaningful names for token length limits.
    private static final int TOKEN_MIN_LENGTH = 100;
    private static final int TOKEN_MAX_LENGTH = 10000;

    private static final ObjectReader TOKEN_READER = new ObjectMapper().readerFor(WebEidAuthToken.class);

    AuthTokenValidatorManager(AuthTokenValidationConfiguration configuration) throws JceException {
        this.tokenValidatorFactory = AuthTokenVersionValidatorFactory.create(configuration);
    }

    @Override
    public WebEidAuthToken parse(String authToken) throws AuthTokenException {
        try {
            LOG.info("Starting token parsing");
            validateTokenLength(authToken);
            return parseToken(authToken);
        } catch (Exception e) {
            // Generally "log and rethrow" is an antipattern, but it fits with the surrounding logging style.
            LOG.warn("Token parsing failed: {}: {}", e.getClass().getName(), e.getMessage());
            throw e;
        }
    }

    @Override
    public ValidationInfo validate(WebEidAuthToken authToken, String currentChallengeNonce) throws AuthTokenException {
        try {
            Objects.requireNonNull(authToken, "authToken must not be null");
            LOG.info("Starting token validation");
            return tokenValidatorFactory
                .getValidatorFor(authToken.format())
                .validate(authToken, currentChallengeNonce);
        } catch (Exception e) {
            // Generally "log and rethrow" is an antipattern, but it fits with the surrounding logging style.
            LOG.warn("Token validation failed: {}: {}", e.getClass().getName(), e.getMessage());
            throw e;
        }
    }

    private void validateTokenLength(String authToken) throws AuthTokenParseException {
        if (authToken == null || authToken.length() < TOKEN_MIN_LENGTH) {
            throw new AuthTokenParseException("Auth token is null or too short");
        }
        if (authToken.length() > TOKEN_MAX_LENGTH) {
            throw new AuthTokenParseException("Auth token is too long");
        }
    }

    private WebEidAuthToken parseToken(String authToken) throws AuthTokenParseException {
        try {
            final WebEidAuthToken token = TOKEN_READER.readValue(authToken);
            if (token == null) {
                throw new AuthTokenParseException("Web eID authentication token is null");
            }
            return token;
        } catch (IOException e) {
            throw new AuthTokenParseException("Error parsing Web eID authentication token", e);
        }
    }

}
