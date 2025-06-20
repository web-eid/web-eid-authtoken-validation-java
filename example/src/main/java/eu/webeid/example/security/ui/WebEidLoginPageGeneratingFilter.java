// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.example.security.ui;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.lang.NonNull;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.thymeleaf.ITemplateEngine;
import org.thymeleaf.context.Context;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class WebEidLoginPageGeneratingFilter extends OncePerRequestFilter {

    private final RequestMatcher requestMatcher;
    private final String loginProcessingPath;
    private final ITemplateEngine templateEngine;
    private final boolean useSpaConfiguration;

    public WebEidLoginPageGeneratingFilter(
        String path,
        String loginProcessingPath,
        ITemplateEngine templateEngine,
        boolean useSpaConfiguration
    ) {
        this.requestMatcher = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, path);
        this.loginProcessingPath = loginProcessingPath;
        this.templateEngine = templateEngine;
        this.useSpaConfiguration = useSpaConfiguration;
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response, @NonNull FilterChain chain)
        throws IOException, ServletException {
        if (!requestMatcher.matches(request)) {
            chain.doFilter(request, response);
            return;
        }

        var csrf = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (csrf == null) {
            csrf = (CsrfToken) request.getAttribute("_csrf");
        }

        String html = renderTemplate(csrf);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.TEXT_HTML_VALUE);
        response.getWriter().write(html);
    }

    private String renderTemplate(CsrfToken csrf) {
        var ctx = new Context();
        ctx.setVariable("loginProcessingPath", loginProcessingPath);
        ctx.setVariable("useSpaConfiguration", useSpaConfiguration);
        ctx.setVariable("csrfHeaderName", csrf != null ? csrf.getHeaderName() : "X-CSRF-TOKEN");
        ctx.setVariable("csrfToken", csrf != null ? csrf.getToken() : "");
        return templateEngine.process("webeid-login", ctx);
    }
}
