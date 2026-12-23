// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT


package eu.webeid.example.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;


@Validated
@ConfigurationProperties(prefix = "web-eid-auth-token")
public record WebEidAuthTokenProperties(@Valid @NotNull WebEidAuthTokenValidation validation) {

    public record WebEidAuthTokenValidation(
        @NotBlank
        @Pattern(
            regexp = "^https://[A-Za-z0-9.-]+(:\\d{1,5})?$",
            message = "Origin URL must be in the form of 'https://' <hostname> [ ':' <port> ] and not end with a trailing slash"
        )
        String localOrigin,
        String siteCertHash,
        String trustStorePassword,
        @NotNull Boolean useDigiDoc4jProdConfiguration) {

        public String corsAllowedOrigin() {
            return localOrigin;
        }
    }
}
