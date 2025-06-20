// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.example.security;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectWriter;
import eu.webeid.example.config.WebEidAuthTokenProperties;
import eu.webeid.example.config.WebEidMobileProperties;
import eu.webeid.security.challenge.ChallengeNonceGenerator;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.lang.NonNull;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public final class WebEidMobileAuthInitFilter extends OncePerRequestFilter {
    private static final String WEB_EID_MOBILE_AUTH_PATH = "auth";
    private static final ObjectWriter OBJECT_WRITER = new ObjectMapper().writer();
    private final RequestMatcher requestMatcher;
    private final ChallengeNonceGenerator nonceGenerator;
    private final String mobileLoginPath;
    private final WebEidMobileProperties webEidMobileProperties;
    private final WebEidAuthTokenProperties webEidAuthTokenProperties;

    public WebEidMobileAuthInitFilter(String path, String mobileLoginPath, ChallengeNonceGenerator nonceGenerator,
            WebEidMobileProperties webEidMobileProperties, WebEidAuthTokenProperties webEidAuthTokenProperties) {
        this.requestMatcher = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, path);
        this.nonceGenerator = nonceGenerator;
        this.mobileLoginPath = mobileLoginPath;
        this.webEidMobileProperties = webEidMobileProperties;
        this.webEidAuthTokenProperties = webEidAuthTokenProperties;
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain chain) throws IOException, ServletException {
        if (!requestMatcher.matches(request)) {
            chain.doFilter(request, response);
            return;
        }

        var challenge = nonceGenerator.generateAndStoreNonce();

        String loginUri = UriComponentsBuilder
                .fromUriString(webEidAuthTokenProperties.validation().localOrigin())
                .path(mobileLoginPath)
                .build()
                .toUriString();

        String payloadJson = OBJECT_WRITER.writeValueAsString(
            new AuthPayload(challenge.getBase64EncodedNonce(), loginUri,
                webEidMobileProperties.requestSigningCert() ? Boolean.TRUE : null)
        );
        String encoded = Base64.getEncoder().encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        String authUri = getAuthUri(encoded);

        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        OBJECT_WRITER.writeValue(response.getWriter(), new AuthUri(authUri));
    }

    private String getAuthUri(String encodedPayload) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(webEidMobileProperties.baseRequestUri());
        if (webEidMobileProperties.baseRequestUri().startsWith("http")) {
            builder.pathSegment(WEB_EID_MOBILE_AUTH_PATH);
        } else {
            builder.host(WEB_EID_MOBILE_AUTH_PATH);
        }
        return builder.fragment(encodedPayload).toUriString();
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    record AuthPayload(
        String challenge,
        String loginUri,
        Boolean getSigningCertificate) {
    }

    record AuthUri(String authUri) {
    }
}
