// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.security;

import com.fasterxml.jackson.core.JsonProcessingException;
import eu.webeid.security.authtoken.WebEidAuthToken;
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

        assertDoesNotThrow(() ->
                new WebEidAjaxLoginProcessingFilter("/auth/login", authenticationManager)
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
    void whenJsonIsMalformed_thenPreservesCauseInAuthenticationFailure() throws Exception {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getMethod()).thenReturn(HttpMethod.POST.name());
        when(request.getContentType()).thenReturn(MediaType.APPLICATION_JSON_VALUE);
        when(request.getReader()).thenReturn(new BufferedReader(new StringReader("{")));
        final AuthenticationManager manager = mock(AuthenticationManager.class);

        assertThatThrownBy(() -> new WebEidAjaxLoginProcessingFilter("/auth/login", manager)
                .attemptAuthentication(request, mock(HttpServletResponse.class)))
                .isInstanceOf(BadCredentialsException.class)
                .hasCauseInstanceOf(JsonProcessingException.class);
        verifyNoInteractions(manager);
    }
}
