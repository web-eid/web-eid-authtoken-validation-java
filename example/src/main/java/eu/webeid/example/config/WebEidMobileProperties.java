// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.example.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "web-eid-mobile")
public record WebEidMobileProperties(
    @NotBlank @Pattern(regexp = "^.*(?:[^/]|://)$", message = "Base URI must not have a trailing slash") String baseRequestUri,
    @DefaultValue("") @Pattern(regexp = "^(?:|https://[A-Za-z0-9.-]+(:\\d{1,5})?)$",
        message = "API origin must be empty or in the form of 'https://' <hostname> [ ':' <port> ]") String apiOrigin,
    @DefaultValue("true") boolean enabled,
    boolean requestSigningCert) {
}
