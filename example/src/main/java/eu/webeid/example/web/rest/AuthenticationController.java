// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.web.rest;

import com.fasterxml.jackson.core.JsonProcessingException;
import eu.webeid.example.security.ajax.AjaxAuthenticationSuccessHandler.AuthSuccessDTO;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("auth")
public class AuthenticationController {

    @PreAuthorize("isAuthenticated()")
    @GetMapping("user")
    public String user(Authentication authentication) throws JsonProcessingException {
        return AuthSuccessDTO.asJson(authentication);
    }
}
