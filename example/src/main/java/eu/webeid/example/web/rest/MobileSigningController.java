// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.web.rest;

import eu.webeid.example.config.WebEidMobileProperties;
import eu.webeid.example.security.WebEidAuthentication;
import eu.webeid.example.service.MobileSigningService;
import eu.webeid.example.service.MobileSigningService.MobileInitRequest;
import eu.webeid.example.service.SigningService;
import eu.webeid.example.service.dto.CertificateDTO;
import eu.webeid.example.service.dto.FileDTO;
import eu.webeid.example.service.dto.SignatureDTO;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.annotation.Secured;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.ModelAndView;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;

import static eu.webeid.example.security.WebEidAuthenticationProvider.ROLE_USER;

@RestController
@RequestMapping("sign/mobile")
@Secured(ROLE_USER)
@ConditionalOnProperty(name = "web-eid-mobile.enabled", havingValue = "true", matchIfMissing = true)
public class MobileSigningController {

    private final SigningService signingService;
    private final MobileSigningService mobileSigningService;
    private final WebEidMobileProperties webEidMobileProperties;

    public MobileSigningController(SigningService signingService, MobileSigningService mobileSigningService,
                                   WebEidMobileProperties webEidMobileProperties) {
        this.signingService = signingService;
        this.mobileSigningService = mobileSigningService;
        this.webEidMobileProperties = webEidMobileProperties;
    }

    @PostMapping("init")
    public ResponseEntity<MobileInitRequest> mobileInit(WebEidAuthentication authentication)
            throws CertificateException, IOException, NoSuchAlgorithmException {
        return ResponseEntity.ok(mobileSigningService.initCertificateOrSigningRequest(authentication));
    }

    @GetMapping("certificate")
    public ModelAndView mobileCertificateResponse() {
        return callbackView();
    }

    @PostMapping("certificate")
    public ResponseEntity<MobileInitRequest> mobileCertificate(@RequestBody CertificateDTO certificateDTO,
            WebEidAuthentication authentication) throws CertificateException, IOException, NoSuchAlgorithmException {
        return ResponseEntity.ok(mobileSigningService.initSigningRequest(authentication, certificateDTO));
    }

    @GetMapping("signature")
    public ModelAndView mobileSignatureResponse() {
        return callbackView();
    }

    @PostMapping("signature")
    public ResponseEntity<FileDTO> mobileSignature(@RequestBody SignatureDTO signatureDTO) {
        return ResponseEntity.ok(signingService.signContainer(signatureDTO));
    }

    private ModelAndView callbackView() {
        return new ModelAndView("webeid-callback", "apiOrigin", webEidMobileProperties.apiOrigin());
    }
}
