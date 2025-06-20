// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.config;

import eu.webeid.example.security.WebEidAjaxLoginProcessingFilter;
import eu.webeid.example.security.WebEidChallengeNonceFilter;
import eu.webeid.example.security.WebEidMobileAuthInitFilter;
import eu.webeid.example.security.ui.WebEidLoginPageGeneratingFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = {
    "web-eid-mobile.enabled=false",
    "spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.thymeleaf.ThymeleafAutoConfiguration"
})
class WebEidWithoutMobileSupportTest {

    @Test
    void registersStandardWebEidFiltersAndOmitsMobileFilters(@Autowired SecurityFilterChain chain) {
        assertThat(chain.getFilters()).extracting(Object::getClass)
            .containsSubsequence(WebEidChallengeNonceFilter.class, WebEidAjaxLoginProcessingFilter.class)
            .doesNotContain(WebEidMobileAuthInitFilter.class, WebEidLoginPageGeneratingFilter.class);
    }
}
