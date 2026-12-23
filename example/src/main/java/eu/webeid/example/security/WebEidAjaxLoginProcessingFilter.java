// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.security;

import eu.webeid.example.security.ajax.AjaxAuthenticationFailureHandler;
import eu.webeid.example.security.ajax.AjaxAuthenticationSuccessHandler;
import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.validator.AuthTokenValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpMethod;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.authentication.session.SessionFixationProtectionStrategy;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.io.IOException;
import java.io.StringWriter;

public class WebEidAjaxLoginProcessingFilter extends AbstractAuthenticationProcessingFilter {
    private static final Logger LOG = LoggerFactory.getLogger(WebEidAjaxLoginProcessingFilter.class);

    private final AuthTokenValidator authTokenValidator;

    public WebEidAjaxLoginProcessingFilter(
        String defaultFilterProcessesUrl,
        AuthenticationManager authenticationManager,
        AuthTokenValidator authTokenValidator
    ) {
        super(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, defaultFilterProcessesUrl));
        this.authTokenValidator = authTokenValidator;
        this.setAuthenticationManager(authenticationManager);
        this.setAuthenticationSuccessHandler(new AjaxAuthenticationSuccessHandler());
        this.setAuthenticationFailureHandler(new AjaxAuthenticationFailureHandler());
        this.setSessionAuthenticationStrategy(new SessionFixationProtectionStrategy());
        this.setSecurityContextRepository(new HttpSessionSecurityContextRepository());
    }

    @Override
    public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response)
        throws AuthenticationException {
        requireJsonContentType(request);
        LOG.info("attemptAuthentication(): Reading request body");
        final WebEidAuthToken webEidAuthToken = parseWebEidAuthToken(request);
        LOG.info("attemptAuthentication(): Creating token");
        final PreAuthenticatedAuthenticationToken token = new PreAuthenticatedAuthenticationToken(null, webEidAuthToken);
        LOG.info("attemptAuthentication(): Calling authentication manager");
        return getAuthenticationManager().authenticate(token);
    }

    private static void requireJsonContentType(HttpServletRequest request) {
        try {
            MediaType contentType = MediaType.parseMediaType(request.getContentType());
            if (!MediaType.APPLICATION_JSON.equalsTypeAndSubtype(contentType)) {
                LOG.warn("Content type not supported: {}", contentType);
                throw new AuthenticationServiceException("Content type not supported: " + contentType);
            }
        } catch (InvalidMediaTypeException e) {
            LOG.warn("Invalid content type", e);
            throw new AuthenticationServiceException("Invalid content type", e);
        }
    }

    private WebEidAuthToken parseWebEidAuthToken(HttpServletRequest request) {
        try {
            StringWriter authToken = new StringWriter();
            request.getReader().transferTo(authToken);
            return authTokenValidator.parse(authToken.toString());
        } catch (AuthTokenException e) {
            throw new BadCredentialsException("Unable to parse the Web eID authentication token", e);
        } catch (IOException e) {
            throw new AuthenticationServiceException("I/O error while reading the Web eID authentication token", e);
        }
    }
}
