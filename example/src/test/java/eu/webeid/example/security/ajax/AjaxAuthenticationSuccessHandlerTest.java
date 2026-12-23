// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.security.ajax;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class AjaxAuthenticationSuccessHandlerTest {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Test
    void whenAuthenticationSucceeds_thenResponseUsesUtf8Encoding() throws Exception {
        var response = new MockHttpServletResponse();
        var authentication = new TestingAuthenticationToken("Tõnu Õun", null, "ROLE_USER");

        new AjaxAuthenticationSuccessHandler().onAuthenticationSuccess(
            new MockHttpServletRequest(), response, authentication);

        assertThat(response.getCharacterEncoding()).isEqualTo(StandardCharsets.UTF_8.name());
        assertThat(response.getContentType()).isEqualTo("application/json;charset=UTF-8");
        JsonNode responseJson = OBJECT_MAPPER.readTree(response.getContentAsString(StandardCharsets.UTF_8));
        assertThat(responseJson.get("sub").textValue()).isEqualTo("Tõnu Õun");
        assertThat(responseJson.get("auth").textValue()).isEqualTo("[ROLE_USER]");
    }
}
