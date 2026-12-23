// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.web;

import eu.webeid.example.config.WebEidMobileProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class IndexController {
    private final WebEidMobileProperties webEidMobileProperties;

    public IndexController(WebEidMobileProperties webEidMobileProperties) {
        this.webEidMobileProperties = webEidMobileProperties;
    }

    @GetMapping("/")
    public String welcome(Model model, HttpServletRequest request) {
        model.addAttribute("serverName", request.getServerName());
        model.addAttribute("webEidMobileProperties", webEidMobileProperties);
        return "index";
    }
}
