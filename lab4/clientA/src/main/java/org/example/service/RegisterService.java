package org.example.service;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.example.model.Partner;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

@Slf4j
@Service
@RequiredArgsConstructor
public class RegisterService {
    private final RestClient restClient;
    private final StringBuffer logok = new StringBuffer();
    @Getter
    private String currentCaUrl;
    @Getter
    private String rootCaPem;
    private String clientCertPem;


    @Value("${client.id}")
    @Getter
    private String clientId;

    @Value("${public.url}")
    private String publicUrl;

    @Value("${keyserver.url:}")
    private String initialKeyServerUrl;

    @Value("${ca.url:}")
    private String initialCaUrl;

    @Value("${ca.fingerprint:}")
    private String initialCaFingerprint;

    @Value("${ca.registration.code:}")
    private String initialRegistrationCode;

    @Getter
    private volatile String currentKeyServerUrl;

    @Getter
    private volatile KeyPair rsaKeyPair;

    private void appendLog(String event) {
        String line = LocalDateTime.now() + ", Kliens: " + clientId + ", session_id: -, " + event;
        log.info(line);
        logok.append(line).append("\n");
    }

    public String getLog() {
        return logok.toString();
    }

    @PostConstruct
    public void init() {
        if (initialKeyServerUrl == null || initialKeyServerUrl.isBlank()
                || initialCaUrl == null || initialCaUrl.isBlank()
                || initialCaFingerprint == null || initialCaFingerprint.isBlank()
                || initialRegistrationCode == null || initialRegistrationCode.isBlank()) {
            appendLog("indulaskori regisztracio kihagyva (varakozas /control/configure hivasra)");
            return;
        }
        try {
            modifyAfterConfigure(
                    initialKeyServerUrl,
                    initialCaUrl,
                    initialCaFingerprint,
                    initialRegistrationCode
            );
        } catch (Exception e) {
            appendLog("indulaskori regisztracio sikertelen (" + initialKeyServerUrl + "): " + e.getMessage());
        }
    }

    public synchronized void modifyAfterConfigure(
            String newKeyServerUrl,
            String caUrl,
            String caFingerprint,
            String registrationCode) throws Exception {

        this.currentKeyServerUrl = newKeyServerUrl;
        this.currentCaUrl = caUrl;

        appendLog("Gyokertanusitvany letoltese: GET " + caUrl + "/ca.pem");
        String caPem = restClient.get()
                .uri(caUrl + "/ca.pem")
                .retrieve()
                .body(String.class);

        if (caPem == null || caPem.isBlank()) {
            appendLog("HIBA: ures /ca.pem valasz");
            throw new SecurityException("Empty CA certificate");
        }

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate caCert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(caPem.getBytes(StandardCharsets.UTF_8)));

        byte[] caHash = MessageDigest.getInstance("SHA-256").digest(caCert.getEncoded());
        String actualFingerprint = HexFormat.of().formatHex(caHash);

        if (caFingerprint == null || !actualFingerprint.equals(caFingerprint.trim().toLowerCase())) {
            appendLog("HIBA: CA ujjlenyomat elteres! Vart=" + caFingerprint + ", kapott=" + actualFingerprint);
            throw new SecurityException("CA fingerprint mismatch");
        }
        this.rootCaPem = caPem;
        appendLog("CA ujjlenyomat OK: " + actualFingerprint);

        // kulcspár generálása (ugyanúgy, mint eddig)
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        this.rsaKeyPair = kpg.generateKeyPair();

        RSAPublicKey publicKey = (RSAPublicKey) this.rsaKeyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) this.rsaKeyPair.getPrivate();

        byte[] nBytes = toUnsignedBytes(publicKey.getModulus());
        byte[] eBytes = toUnsignedBytes(publicKey.getPublicExponent());
        appendLog("RSA-2048 kulcspar generalva -> n=" + HexFormat.of().formatHex(nBytes)
                + ", e=" + HexFormat.of().formatHex(eBytes));

        // CSR clientidval
        X500Name subject = new X500Name("CN=" + clientId);
        PKCS10CertificationRequestBuilder csrBuilder =
                new JcaPKCS10CertificationRequestBuilder(subject, publicKey);
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .build(privateKey);
        PKCS10CertificationRequest csr = csrBuilder.build(signer);
        String csrPem = toPem(csr);


        appendLog("Tanusitvany igenylese: POST " + caUrl + "/issue");
        Map<String, String> issueBody = Map.of(
                "client_id", clientId,
                "csr", csrPem,
                "registration_code", registrationCode
        );

        @SuppressWarnings("unchecked")
        Map<String, String> issueResp = restClient.post()
                .uri(caUrl + "/issue")
                .contentType(MediaType.APPLICATION_JSON)
                .body(issueBody)
                .retrieve()
                .body(Map.class);

        if (issueResp == null || !issueResp.containsKey("cert")) {
            appendLog("HIBA: a CA nem adott vissza tanusitvanyt");
            throw new IllegalStateException("CA did not return a certificate");
        }
        this.clientCertPem = issueResp.get("cert");
        appendLog("Tanusitvany sikeresen megkapva a CA-tol");


        Partner regist = new Partner(clientId, publicUrl, this.clientCertPem);

        appendLog("regisztracio kuldese (POST " + currentKeyServerUrl + "/register), url: " + publicUrl);

        restClient.post()
                .uri(currentKeyServerUrl + "/register")
                .contentType(MediaType.APPLICATION_JSON)
                .body(regist)
                .retrieve()
                .toBodilessEntity();

        appendLog("regisztracio sikeres (" + currentKeyServerUrl + "/register)");
    }

    private String toPem(Object obj) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(sw)) {
            pemWriter.writeObject(obj);
        }
        return sw.toString();
    }

    public String getPrivateKeyPem() throws Exception {
        if (this.rsaKeyPair == null || this.rsaKeyPair.getPrivate() == null) {
            throw new IllegalStateException("Nincs generalt kulcspar");
        }
        return toPem(this.rsaKeyPair.getPrivate());
    }

    public String getClientCertPem() {
        if (this.clientCertPem == null || this.clientCertPem.isBlank()) {
            throw new IllegalStateException("Nincs tanusitvany");
        }
        return this.clientCertPem;
    }


    private byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            return Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return bytes;
    }
}