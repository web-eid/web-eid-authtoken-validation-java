// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

package eu.webeid.example.service;

import eu.webeid.example.config.WebEidAuthTokenProperties;
import eu.webeid.example.security.WebEidAuthentication;
import eu.webeid.example.service.dto.CertificateDTO;
import eu.webeid.example.service.dto.DigestDTO;
import eu.webeid.example.service.dto.FileDTO;
import eu.webeid.example.service.dto.SignatureDTO;
import eu.webeid.security.certificate.CertificateData;
import jakarta.servlet.http.HttpSession;
import jakarta.xml.bind.DatatypeConverter;
import org.apache.commons.io.FilenameUtils;
import org.digidoc4j.Configuration;
import org.digidoc4j.Container;
import org.digidoc4j.ContainerBuilder;
import org.digidoc4j.DataFile;
import org.digidoc4j.DataToSign;
import org.digidoc4j.DigestAlgorithm;
import org.digidoc4j.Signature;
import org.digidoc4j.SignatureBuilder;
import org.digidoc4j.SignatureProfile;
import org.digidoc4j.utils.TokenAlgorithmSupport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectFactory;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.security.access.annotation.Secured;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Objects;

import static eu.webeid.example.security.WebEidAuthenticationProvider.ROLE_USER;

@Service
@Secured(ROLE_USER)
public class SigningService {

    private static final String SESSION_ATTR_FILE = "file-to-sign";
    private static final String SESSION_ATTR_CONTAINER = "container-to-sign";
    private static final String SESSION_ATTR_DATA = "data-to-sign";
    private static final Logger LOG = LoggerFactory.getLogger(SigningService.class);
    private final Configuration signingConfiguration;
    private final ObjectFactory<HttpSession> httpSessionFactory;

    public SigningService(ObjectFactory<HttpSession> httpSessionFactory, WebEidAuthTokenProperties authTokenProperties) {
        this.httpSessionFactory = httpSessionFactory;
        signingConfiguration = Configuration.of(authTokenProperties.validation().useDigiDoc4jProdConfiguration() ?
            Configuration.Mode.PROD : Configuration.Mode.TEST);
        // Use automatic AIA OCSP URL selection from certificate for signatures.
        signingConfiguration.setPreferAiaOcsp(true);
    }

    private HttpSession currentSession() {
        return httpSessionFactory.getObject();
    }

    /**
     * Prepares given container {@link Container} for the signature process.
     *
     * @param certificateDTO user's X.509 certificate
     * @param authentication authenticated principal
     * @return data to be signed
     */
    public DigestDTO prepareContainer(CertificateDTO certificateDTO, WebEidAuthentication authentication) throws CertificateException, NoSuchAlgorithmException, IOException {
        final X509Certificate certificate = certificateDTO.toX509Certificate();
        final String signingIdCode = CertificateData.getSubjectIdCode(certificate)
                .orElseThrow(() -> new RuntimeException("Certificate does not contain subject ID code"));
        if (!signingIdCode.equals(authentication.getIdCode())) {
            throw new IllegalArgumentException("Authenticated subject ID code differs from " +
                    "signing certificate subject ID code");
        }

        final FileDTO fileDTO = FileDTO.getExampleForSigningFromResources();
        final Container containerToSign = getContainerToSign(fileDTO);
        final String containerName = generateContainerName(fileDTO.getName());

        currentSession().setAttribute(SESSION_ATTR_CONTAINER, containerToSign);
        currentSession().setAttribute(SESSION_ATTR_FILE, fileDTO);

        LOG.info("Preparing container for signing for file '{}'", containerName);

        final DigestAlgorithm signatureDigestAlgorithm = TokenAlgorithmSupport.determineSignatureDigestAlgorithm(certificate);
        final String digestAlgorithmName = signatureDigestAlgorithm.uri().getRef()
                .toUpperCase().replace("SHA", "SHA-"); // SHA256 -> SHA-256
        if (!certificateDTO.getSupportedHashFunctionNames().contains(digestAlgorithmName)) {
            throw new IllegalArgumentException("Determined signature digest algorithm '" + digestAlgorithmName +
                    "' is not supported. Supported algorithms are: " + String.join(", ", certificateDTO.getSupportedHashFunctionNames()));
        }

        final DataToSign dataToSign = SignatureBuilder
                .aSignature(containerToSign)
                .withSignatureProfile(SignatureProfile.LT) // AIA OCSP is supported for signatures with LT or LTA profile.
                .withSigningCertificate(certificate)
                .withSignatureDigestAlgorithm(signatureDigestAlgorithm)
                .buildDataToSign();

        currentSession().setAttribute(SESSION_ATTR_DATA, dataToSign);

        LOG.info("Successfully prepared container for signing for file '{}'", containerName);

        final byte[] digest = signatureDigestAlgorithm.getDssDigestAlgorithm().getMessageDigest()
                .digest(dataToSign.getDataToSign());

        return new DigestDTO(DatatypeConverter.printBase64Binary(digest), digestAlgorithmName);
    }

    /**
     * Signs a {@link Container} using given {@link SignatureDTO}.
     * Container to sign is taken from the current session.
     *
     * @param signatureDTO signature DTO
     * @return fileDTO
     */
    public FileDTO signContainer(SignatureDTO signatureDTO) {
        FileDTO fileDTO = (FileDTO) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_FILE));
        Container containerToSign = (Container) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_CONTAINER));
        DataToSign dataToSign = (DataToSign) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_DATA));

        byte[] signatureBytes = DatatypeConverter.parseBase64Binary(signatureDTO.base64Signature());
        Signature signature = dataToSign.finalize(signatureBytes);
        containerToSign.addSignature(signature);
        currentSession().setAttribute(SESSION_ATTR_CONTAINER, containerToSign);

        return new FileDTO(generateContainerName(fileDTO.getName()));
    }

    public String getContainerName() {
        FileDTO fileDTO = (FileDTO) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_FILE));
        return generateContainerName(fileDTO.getName());
    }

    public ByteArrayResource getSignedContainerAsResource() throws IOException {
        Container signedContainer = (Container) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_CONTAINER));
        try (final InputStream stream = signedContainer.saveAsStream()) {
            return new ByteArrayResource(stream.readAllBytes());
        }
    }

    private Container getContainerToSign(FileDTO fileDTO) {
        LOG.info("Creating container for file '{}'", fileDTO.getName());

        final DataFile dataFile = new DataFile(fileDTO.getContentBytes(), fileDTO.getName(), fileDTO.getContentType());
        return ContainerBuilder
                .aContainer(Container.DocumentType.ASICE)
                .withDataFile(dataFile)
                .withConfiguration(signingConfiguration)
                .build();
    }

    private String generateContainerName(String fileName) {
        return FilenameUtils.removeExtension(fileName) + ".asice";
    }

    /*  Here is an example method that demonstrates how to handle file uploads.
     *  See also SigningController.upload().
     *
     * Creates a {@link Container} using given name and files.
     *
     * @param fileDTO container file
     * @return new {@link Container} instance
    public FileDTO createContainer(FileDTO fileDTO) {

        Container containerToSign = getContainerToSign(fileDTO);

        currentSession().setAttribute(SESSION_ATTR_CONTAINER, containerToSign);
        currentSession().setAttribute(SESSION_ATTR_FILE, fileDTO);

        FileDTO newFileDTO = new FileDTO(fileDTO.getName());
        return newFileDTO;
    }
    */
    /* When using uploaded files, retrieve file information and container from the session in prepareContainer().

    FileDTO fileDTO = (FileDTO) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_FILE));
    Container containerToSign = (Container) Objects.requireNonNull(currentSession().getAttribute(SESSION_ATTR_CONTAINER));
     */
}
