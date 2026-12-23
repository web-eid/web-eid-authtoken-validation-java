// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.config;

import eu.webeid.example.security.WebEidAjaxLoginProcessingFilter;
import eu.webeid.example.security.WebEidAuthenticationProvider;
import eu.webeid.example.security.WebEidChallengeNonceFilter;
import eu.webeid.example.security.WebEidMobileAuthInitFilter;
import eu.webeid.example.security.ui.WebEidLoginPageGeneratingFilter;
import eu.webeid.security.challenge.ChallengeNonceGenerator;
import eu.webeid.security.validator.AuthTokenValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfTokenRequestHandler;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.thymeleaf.ITemplateEngine;

import java.util.function.Supplier;

@Configuration
@ConfigurationPropertiesScan
@EnableWebSecurity
@EnableMethodSecurity(securedEnabled = true)
public class ApplicationConfiguration {

    private static final String CSRF_COOKIE_NAME = "WEBEID-XSRF-TOKEN";

    @Bean
    public SecurityFilterChain filterChain(
        HttpSecurity http,
        WebEidAuthenticationProvider webEidAuthenticationProvider,
        AuthenticationConfiguration authConfig,
        ChallengeNonceGenerator challengeNonceGenerator,
        ObjectProvider<ITemplateEngine> templateEngineProvider,
        WebEidMobileProperties webEidMobileProperties,
        WebEidAuthTokenProperties webEidAuthTokenProperties,
        AuthTokenValidator authTokenValidator,
        CsrfConfigurationProperties csrfConfig,
        ServerProperties serverConfig
    ) throws Exception {
        if (csrfConfig.isUseSpaConfiguration()) {
            http
                .csrf(csrf -> csrf
                    .csrfTokenRepository(createDefaultCsrfTokenRepository(csrfConfig.getCookieDomain()))
                    .csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler()))
                .cors(Customizer.withDefaults());
        }
        http.addFilterBefore(new WebEidChallengeNonceFilter("/auth/challenge", challengeNonceGenerator),
            UsernamePasswordAuthenticationFilter.class);
        // Mobile authentication adds two endpoints to the standard Web eID filter chain.
        if (webEidMobileProperties.enabled()) {
            http
                .addFilterBefore(new WebEidMobileAuthInitFilter("/auth/mobile/init", "/auth/mobile/login",
                    challengeNonceGenerator, webEidMobileProperties, webEidAuthTokenProperties), WebEidChallengeNonceFilter.class)
                .addFilterBefore(new WebEidLoginPageGeneratingFilter("/auth/mobile/login",
                    webEidMobileProperties.apiOrigin() + "/auth/login",
                    templateEngineProvider.getObject(), csrfConfig.isUseSpaConfiguration()), UsernamePasswordAuthenticationFilter.class);
        }
        return http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/css/**", "/files/**", "/img/**", "/js/**", "/scripts/**").permitAll()
                .requestMatchers("/").permitAll()
                .anyRequest().authenticated()
            )
            .authenticationProvider(webEidAuthenticationProvider)
            .addFilterBefore(new WebEidAjaxLoginProcessingFilter("/auth/login", authConfig.getAuthenticationManager(),
                authTokenValidator), UsernamePasswordAuthenticationFilter.class)
            .exceptionHandling(ex -> ex.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .logout(l -> l.deleteCookies(StringUtils.defaultIfBlank(serverConfig.getServlet().getSession().getCookie().getName(), "JSESSIONID"))
                .logoutSuccessHandler(new HttpStatusReturningLogoutSuccessHandler()))
            .headers(h -> h.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin))
            .build();
    }

    @ConditionalOnProperty(name = "web-eid-auth-token.csrf.use-spa-configuration", havingValue = "true")
    @Bean
    public WebMvcConfigurer corsConfigurer(WebEidAuthTokenProperties config) {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                    .allowedOrigins(config.validation().corsAllowedOrigin())
                    .allowCredentials(true);
            }
        };
    }

    private CookieCsrfTokenRepository createDefaultCsrfTokenRepository(String cookieDomain) {
        CookieCsrfTokenRepository cookieCsrfTokenRepository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        cookieCsrfTokenRepository.setCookieName(CSRF_COOKIE_NAME);
        cookieCsrfTokenRepository.setCookieCustomizer(cookie -> cookie
            .domain(cookieDomain)
            .sameSite("Lax")
        );
        return cookieCsrfTokenRepository;
    }

    private static final class SpaCsrfTokenRequestHandler implements CsrfTokenRequestHandler {
        private final CsrfTokenRequestHandler plain = new CsrfTokenRequestAttributeHandler();
        private final CsrfTokenRequestHandler xor = new XorCsrfTokenRequestAttributeHandler();

        @Override
        public void handle(HttpServletRequest request, HttpServletResponse response, Supplier<CsrfToken> csrfToken) {
            xor.handle(request, response, csrfToken);
            csrfToken.get();
        }

        @Override
        public String resolveCsrfTokenValue(HttpServletRequest request, CsrfToken csrfToken) {
            String headerValue = request.getHeader(csrfToken.getHeaderName());
            return (StringUtils.isNotBlank(headerValue) ? plain : xor).resolveCsrfTokenValue(request, csrfToken);
        }
    }

}
