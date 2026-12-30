package org.example.service;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.example.service.CaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.security.spec.RSAKeyGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class CaServiceTest {

    @Autowired
    private CaService caService;

    private X509Certificate rootCert;

    @BeforeEach
    void setUp() throws Exception {
        rootCert = parseCert(caService.getCaCertificatePem());
        caService.setCodes(Map.of(
                "test-client-1", "code-valid-1",
                "test-client-2", "code-valid-2"
        ));
    }

    @Test
    void testSuccessfulIssueAndProfile24() throws Exception {
        KeyPair kp = generateRsa2048();
        String csrPem = createCsrPem("test-client-1", kp, kp.getPrivate());

        Instant beforeIssue = Instant.now();
        String certPem = caService.issueCertificate("test-client-1", csrPem, "code-valid-1");
        X509Certificate cert = parseCert(certPem);

        // Verzió: X.509 v3
        assertEquals(3, cert.getVersion(), "A tanusitvanynak X.509 v3-nak kell lennie");

        // Sorozatszám: véletlen, pozitív, legalább 64 bit
        BigInteger serial = cert.getSerialNumber();
        assertTrue(serial.signum() > 0, "A sorozatszamnak pozitivnak kell lennie");
        assertTrue(serial.bitLength() >= 64, "A sorozatszamnak legalabb 64 bitesnek kell lennie");

        // Kiadó: a gyökértanúsítvány alanya
        assertEquals(rootCert.getSubjectX500Principal(), cert.getIssuerX500Principal(),
                "A kiadonak a gyokertanusitvany alanyanak kell lennie");

        // Alany: CN=<client_id>
        assertEquals("CN=test-client-1", cert.getSubjectX500Principal().getName(),
                "Az alany CN-jenek pontosan a client_id-nak kell lennie");

        // Érvényesség: notBefore = kiadás - 5 perc, notAfter <= 30 nap
        Instant notBefore = cert.getNotBefore().toInstant();
        Instant notAfter = cert.getNotAfter().toInstant();
        assertTrue(Duration.between(notBefore, beforeIssue).toMinutes() >= 4
                        && Duration.between(notBefore, beforeIssue).toMinutes() <= 6,
                "notBefore kb. kiadas - 5 perc kell legyen");
        assertTrue(Duration.between(notBefore, notAfter).toDays() <= 31,
                "notAfter legfeljebb 30 nappal a kiadas utan lehet");

        // basicConstraints: CA:FALSE, kritikus
        assertTrue(cert.getCriticalExtensionOIDs().contains(Extension.basicConstraints.getId()),
                "A basicConstraints kiterjesztesnek kritikusnak kell lennie");
        byte[] bcExt = cert.getExtensionValue(Extension.basicConstraints.getId());
        BasicConstraints bc = BasicConstraints.getInstance(ASN1OctetString.getInstance(bcExt).getOctets());
        assertFalse(bc.isCA(), "A kliens tanusitvanynal CA:FALSE kell legyen");

        // keyUsage: digitalSignature, keyEncipherment, kritikus
        assertTrue(cert.getCriticalExtensionOIDs().contains(Extension.keyUsage.getId()),
                "A keyUsage kiterjesztesnek kritikusnak kell lennie");
        byte[] kuExt = cert.getExtensionValue(Extension.keyUsage.getId());
        KeyUsage ku = KeyUsage.getInstance(ASN1OctetString.getInstance(kuExt).getOctets());
        assertTrue(ku.hasUsages(KeyUsage.digitalSignature), "digitalSignature kotelezo");
        assertTrue(ku.hasUsages(KeyUsage.keyEncipherment), "keyEncipherment kotelezo");

        // Aláírás: sha256WithRSAEncryption + ellenőrzés gyökérkulccsal
        assertEquals("SHA256withRSA", cert.getSigAlgName(), "Az alairasnak SHA256withRSA-nak kell lennie");
        assertDoesNotThrow(() -> cert.verify(rootCert.getPublicKey()),
                "A tanusitvany alairasanak ervenyesnek kell lennie a gyokerkulccsal");
    }

    @Test
    void testRejectBadSignatureCsr() throws Exception {
        KeyPair kp = generateRsa2048();
        KeyPair wrongSignerKp = generateRsa2048();
        // A CSR publikus kulcsa kp, de wrongSignerKp írja alá -> érvénytelen aláírás
        String badCsrPem = createCsrPem("test-client-2", kp, wrongSignerKp.getPrivate());

        assertThrows(Exception.class,
                () -> caService.issueCertificate("test-client-2", badCsrPem, "code-valid-2"));
    }

    @Test
    void testRejectMismatchedCn() throws Exception {
        KeyPair kp = generateRsa2048();
        // CN eltér a kért client_id-tól
        String wrongCnCsrPem = createCsrPem("mas-nev", kp, kp.getPrivate());

        assertThrows(Exception.class,
                () -> caService.issueCertificate("test-client-2", wrongCnCsrPem, "code-valid-2"));
    }

    @Test
    void testRejectWrongRegistrationCode() throws Exception {
        KeyPair kp = generateRsa2048();
        String csrPem = createCsrPem("test-client-2", kp, kp.getPrivate());

        assertThrows(Exception.class,
                () -> caService.issueCertificate("test-client-2", csrPem, "rossz-kod-123"));
    }

    @Test
    void testRejectReusedRegistrationCode() throws Exception {
        KeyPair kp = generateRsa2048();
        String csrPem = createCsrPem("test-client-2", kp, kp.getPrivate());

        // Első kiadás sikeres
        assertDoesNotThrow(() -> caService.issueCertificate("test-client-2", csrPem, "code-valid-2"));

        // Második próbálkozás ugyanazzal a kóddal -> elutasítás
        assertThrows(Exception.class,
                () -> caService.issueCertificate("test-client-2", csrPem, "code-valid-2"));
    }

    @Test
    void testRevokeIncludesSerialInCrl() throws Exception {
        KeyPair kp = generateRsa2048();
        String csrPem = createCsrPem("test-client-revoke", kp, kp.getPrivate());
        caService.setCodes(Map.of("test-client-revoke", "code-revoke-1"));

        X509Certificate cert = parseCert(caService.issueCertificate("test-client-revoke", csrPem, "code-revoke-1"));
        BigInteger serial = cert.getSerialNumber();

        caService.revokeClient("test-client-revoke");

        X509CRL crl = parseCrl(caService.generateCrlPem());
        X509CRLEntry entry = crl.getRevokedCertificate(serial);
        assertNotNull(entry, "A visszavont tanusitvany sorozatszamanak szerepelnie kell a CRL-ben");
        assertEquals(serial, entry.getSerialNumber());
        assertDoesNotThrow(() -> crl.verify(rootCert.getPublicKey()),
                "A CRL alairasanak ervenyesnek kell lennie a gyokerkulccsal");
    }

    // --- Segédmetódusok ---

    private KeyPair generateRsa2048() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        return kpg.generateKeyPair();
    }

    private String createCsrPem(String clientId, KeyPair subjectKp, PrivateKey signingKey) throws Exception {
        PKCS10CertificationRequestBuilder p10Builder =
                new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=" + clientId), subjectKp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(signingKey);
        PKCS10CertificationRequest csr = p10Builder.build(signer);
        return "-----BEGIN CERTIFICATE REQUEST-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(csr.getEncoded())
                + "\n-----END CERTIFICATE REQUEST-----\n";
    }

    private X509Certificate parseCert(String pem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
    }

    private X509CRL parseCrl(String pem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509CRL) cf.generateCRL(
                new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
    }

    @DynamicPropertySource
    static void registerCaProps(DynamicPropertyRegistry registry) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        KeyPair kp = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=TestRootCA");
        BigInteger serial = new BigInteger(64, new SecureRandom()).abs().add(BigInteger.ONE);
        Date notBefore = new Date(System.currentTimeMillis() - 60_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 86_400_000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject, serial, notBefore, notAfter, subject, kp.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
        X509Certificate rootCert = new JcaX509CertificateConverter().getCertificate(builder.build(signer));

        String certPem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(rootCert.getEncoded())
                + "\n-----END CERTIFICATE-----\n";
        String keyPem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(kp.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";


        registry.add("CA_CERT_B64", () -> Base64.getEncoder().encodeToString(certPem.getBytes(StandardCharsets.UTF_8)));
        registry.add("CA_KEY_B64", () -> Base64.getEncoder().encodeToString(keyPem.getBytes(StandardCharsets.UTF_8)));
    }

}
