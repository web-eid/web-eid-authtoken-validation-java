// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.security;

import eu.webeid.security.authtoken.WebEidAuthToken;
import eu.webeid.security.exceptions.AuthTokenParseException;
import eu.webeid.security.validator.AuthTokenValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

import java.io.BufferedReader;
import java.io.StringReader;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class WebEidAjaxLoginProcessingFilterTest {

    private static final String AUTH_TOKEN = """
            {
                "format": "web-eid:1.0",
                "algorithm": "ES384",
                "unverifiedCertificate": "test-certificate",
                "signature": "test-signature"
            }
            """;

    @Test
    void testAttemptAuthentication() throws Exception {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        final HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getMethod()).thenReturn(HttpMethod.POST.name());
        when(request.getContentType()).thenReturn(MediaType.APPLICATION_JSON_VALUE);
        when(request.getReader()).thenReturn(new BufferedReader(new StringReader(AUTH_TOKEN)));

        final AuthenticationManager authenticationManager = mock(AuthenticationManager.class);
        final AuthTokenValidator authTokenValidator = mock(AuthTokenValidator.class);
        final WebEidAuthToken parsedAuthToken = new WebEidAuthToken(
            "test-certificate", "test-signature", "ES384", "web-eid:1.0");
        when(authTokenValidator.parse(AUTH_TOKEN)).thenReturn(parsedAuthToken);

        assertDoesNotThrow(() ->
                new WebEidAjaxLoginProcessingFilter("/auth/login", authenticationManager, authTokenValidator)
                        .attemptAuthentication(request, response));

        final ArgumentCaptor<Authentication> authentication = ArgumentCaptor.forClass(Authentication.class);
        verify(authenticationManager).authenticate(authentication.capture());
        assertThat(authentication.getValue()).isExactlyInstanceOf(PreAuthenticatedAuthenticationToken.class);
        assertThat(authentication.getValue().getCredentials()).isInstanceOfSatisfying(WebEidAuthToken.class, dto -> {
            assertThat(dto.format()).isEqualTo("web-eid:1.0");
            assertThat(dto.algorithm()).isEqualTo("ES384");
            assertThat(dto.unverifiedCertificate()).isEqualTo("test-certificate");
            assertThat(dto.signature()).isEqualTo("test-signature");
        });
    }

    @Test
    void whenAuthTokenParsingFails_thenPreservesCauseInAuthenticationFailure() throws Exception {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getMethod()).thenReturn(HttpMethod.POST.name());
        when(request.getContentType()).thenReturn(MediaType.APPLICATION_JSON_VALUE);
        when(request.getReader()).thenReturn(new BufferedReader(new StringReader("{")));
        final AuthenticationManager manager = mock(AuthenticationManager.class);
        final AuthTokenValidator authTokenValidator = mock(AuthTokenValidator.class);
        when(authTokenValidator.parse("{")).thenThrow(
            new AuthTokenParseException("Error parsing Web eID authentication token"));

        assertThatThrownBy(() -> new WebEidAjaxLoginProcessingFilter("/auth/login", manager, authTokenValidator)
                .attemptAuthentication(request, mock(HttpServletResponse.class)))
                .isInstanceOf(BadCredentialsException.class)
                .hasCauseInstanceOf(AuthTokenParseException.class);
        verifyNoInteractions(manager);
    }

    @Test
    void whenAuthTokenExceedsSizeLimit_thenAuthenticationFails() throws Exception {
        final String oversizedAuthToken = "x".repeat(10_001);
        final HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getMethod()).thenReturn(HttpMethod.POST.name());
        when(request.getContentType()).thenReturn(MediaType.APPLICATION_JSON_VALUE);
        when(request.getReader()).thenReturn(new BufferedReader(new StringReader(oversizedAuthToken)));
        final AuthenticationManager manager = mock(AuthenticationManager.class);
        final AuthTokenValidator authTokenValidator = mock(AuthTokenValidator.class);
        when(authTokenValidator.parse(oversizedAuthToken)).thenThrow(new AuthTokenParseException("Auth token is too long"));

        assertThatThrownBy(() -> new WebEidAjaxLoginProcessingFilter(
            "/auth/login", manager, authTokenValidator).attemptAuthentication(request, mock(HttpServletResponse.class)))
            .isInstanceOf(BadCredentialsException.class)
            .hasCauseInstanceOf(AuthTokenParseException.class);
        verifyNoInteractions(manager);
    }
}
