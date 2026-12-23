// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "spring.config.additional-location=classpath:/spa-csrf-test.yaml")
@AutoConfigureMockMvc
class SpaCsrfCrossOriginTest {

    private static final String API = "https://idauth.id.ee";
    private static final String SPA_ORIGIN = "https://id.ee";

    @Autowired
    private MockMvc mvc;

    @Test
    void mobileLoginUsesCsrfCookie() throws Exception {
        MockHttpServletResponse response = mvc.perform(get(SPA_ORIGIN + "/auth/mobile/login").secure(true))
            .andExpect(status().isOk())
            .andReturn().getResponse();

        assertThat(response.getCookie("WEBEID-XSRF-TOKEN")).isNotNull();
        assertThat(response.getContentAsString())
            .doesNotContain("id=\"csrftoken\"", "id=\"csrfheadername\"")
            .contains("fetch(\"https:\\/\\/idauth.id.ee\\/auth\\/login\"");
    }

    @Test
    void mobileSigningCallbackUsesConfiguredApiOrigin() throws Exception {
        MockHttpServletResponse response = mvc.perform(get(SPA_ORIGIN + "/sign/mobile/certificate")
                .with(user("user").roles("USER"))
                .secure(true))
            .andExpect(status().isOk())
            .andReturn().getResponse();

        assertThat(response.getContentAsString())
            .contains("const apiOrigin = \"https:\\/\\/idauth.id.ee\";")
            .contains("const endpoint = apiOrigin + path;");
    }

    @Test
    void spaCanUseTheDomainCookieToRequestAChallenge() throws Exception {
        MockHttpServletResponse response = mvc.perform(get(API + "/").secure(true))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse();

        Cookie token = response.getCookie("WEBEID-XSRF-TOKEN");
        assertThat(token).isNotNull();
        assertThat(token.getDomain()).isEqualTo("id.ee");
        assertThat(token.getPath()).isEqualTo("/");
        assertThat(token.isHttpOnly()).isFalse();
        assertThat(token.getValue()).isNotBlank();
        assertThat(response.getContentAsString())
                .doesNotContain("id=\"csrftoken\"")
                .doesNotContain("id=\"csrfheadername\"");

        mvc.perform(post(API + "/auth/challenge").secure(true)
                .header(HttpHeaders.ORIGIN, SPA_ORIGIN).cookie(token))
            .andExpect(status().isForbidden());

        mvc.perform(post(API + "/auth/challenge").secure(true)
                .header(HttpHeaders.ORIGIN, SPA_ORIGIN).cookie(token)
                .header("X-XSRF-TOKEN", token.getValue()))
            .andExpect(status().isOk())
            .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, SPA_ORIGIN))
            .andExpect(jsonPath("$.nonce").isNotEmpty());
    }

    @Test
    void preflightAllowsOnlyTheConfiguredOrigin() throws Exception {
        mvc.perform(options(API + "/auth/challenge").secure(true)
                .header(HttpHeaders.ORIGIN, SPA_ORIGIN)
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "X-XSRF-TOKEN"))
            .andExpect(status().isOk())
            .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, SPA_ORIGIN))
            .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true"))
            .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, "X-XSRF-TOKEN"));

        mvc.perform(options(API + "/auth/challenge").secure(true)
                .header(HttpHeaders.ORIGIN, "https://other.id.ee")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
            .andExpect(status().isForbidden())
            .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
    }
}
