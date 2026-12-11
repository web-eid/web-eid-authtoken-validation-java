// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.example.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import eu.webeid.security.challenge.ChallengeNonce;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class WebEidMobileAuthInitFilterTest {

    @Autowired
    private ObjectMapper mapper;

    @Autowired
    private MockMvc mvc;

    @Test
    void mobileInitBuildsDeepLinkWithEmbeddedChallenge() throws Exception {
        MockHttpSession session = new MockHttpSession();

        MvcResult result = mvc.perform(post("/auth/mobile/init")
                .with(csrf())
                .session(session)
                .accept(MediaType.APPLICATION_JSON))
            .andExpect(status().isOk())
            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
            .andReturn();

        JsonNode json = mapper.readTree(result.getResponse().getContentAsByteArray());
        String eidAuthUri = json.get("authUri").asText();

        assertThat(eidAuthUri).startsWith("web-eid-mobile://auth#");

        String fragment = eidAuthUri.substring(eidAuthUri.indexOf('#') + 1);
        String payloadJson = new String(Base64.getDecoder().decode(fragment), StandardCharsets.UTF_8);
        JsonNode payload = mapper.readTree(payloadJson);
        String challengeInPayload = payload.get("challenge").asText();
        String challengeInSession = ((ChallengeNonce) Objects.requireNonNull(session.getAttribute("challenge-nonce"))).getBase64EncodedNonce();

        assertThat(challengeInPayload).isEqualTo(challengeInSession);
        assertThat(payload.get("loginUri").asText()).endsWith("/auth/mobile/login");
    }
}
