package org.example.service;

import jakarta.annotation.PostConstruct;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

@Service
public class CaService {

    @Value("${ca.cert.b64}")
    private String caCertB64;

    @Value("${ca.key.b64}")
    private String caKeyB64;

    private X509Certificate caCertificate;
    private PrivateKey caPrivateKey;
    private String caCertificatePem;

    private final SecureRandom secureRandom = new SecureRandom();


    private final Map<String, String> registrationCodes = new ConcurrentHashMap<>();
    private final Set<String> usedCodes = ConcurrentHashMap.newKeySet();
    private final Map<String, List<BigInteger>> issuedSerialsByClient = new ConcurrentHashMap<>();
    private final Map<BigInteger, Date> revokedSerials = new ConcurrentHashMap<>();
    private final List<String> logs = new CopyOnWriteArrayList<>();

    @PostConstruct
    public void init() throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        if (caCertB64 == null || caCertB64.isBlank() || caKeyB64 == null || caKeyB64.isBlank()) {
            throw new IllegalStateException("CA_CERT_B64 és CA_KEY_B64 környezeti változók nincsenek beállítva!");
        }

        byte[] certBytes = Base64.getDecoder().decode(caCertB64.trim());
        byte[] keyBytes = Base64.getDecoder().decode(caKeyB64.trim());

        this.caCertificatePem = new String(certBytes, StandardCharsets.UTF_8);
        String caKeyPem = new String(keyBytes, StandardCharsets.UTF_8);

        // ca.cert
        try (PEMParser parser = new PEMParser(new StringReader(this.caCertificatePem))) {
            Object obj = parser.readObject();
            if (obj instanceof X509CertificateHolder holder) {
                this.caCertificate = new JcaX509CertificateConverter()
                        .setProvider("BC")
                        .getCertificate(holder);
            } else {
                throw new IllegalArgumentException("Érvénytelen gyökértanúsítvány PEM formátum.");
            }
        }

        //ca.key
        try (PEMParser parser = new PEMParser(new StringReader(caKeyPem))) {
            Object obj = parser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");
            if (obj instanceof PEMKeyPair keyPair) {
                this.caPrivateKey = converter.getKeyPair(keyPair).getPrivate();
            } else if (obj instanceof PrivateKeyInfo keyInfo) {
                this.caPrivateKey = converter.getPrivateKey(keyInfo);
            } else {
                throw new IllegalArgumentException("Érvénytelen privát kulcs PEM formátum: " + obj);
            }
        }

        addLog("CA elindult. Gyökértanúsítvány alanya: " + caCertificate.getSubjectX500Principal().getName());
    }

    public String getCaCertificatePem() {
        return caCertificatePem;
    }

    public void setCodes(Map<String, String> codes) {
        for (Map.Entry<String, String> entry : codes.entrySet()) {
            String clientId = entry.getKey();
            String code = entry.getValue();
            if (usedCodes.contains(code)) {
                addLog("FIGYELMEZTETÉS (/control/codes) client_id=" + clientId + " - ez a kód már korábban fel lett használva!");
                continue;
            }
            registrationCodes.put(clientId, code);
        }
        addLog("Regisztrációs kódok frissítve (" + codes.size() + " kliens): " + codes.keySet());
    }

    public String issueCertificate(String clientId, String csrPem, String registrationCode) {

        // 403
        String expectedCode = registrationCodes.get(clientId);
        if (expectedCode == null || !expectedCode.equals(registrationCode) || usedCodes.contains(registrationCode)) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: érvénytelen vagy már felhasznált regisztrációs kód");
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid or already used registration code");
        }


        // 400
        PKCS10CertificationRequest csr;
        try (PEMParser parser = new PEMParser(new StringReader(csrPem))) {
            Object obj = parser.readObject();
            if (!(obj instanceof PKCS10CertificationRequest req)) {
                throw new IllegalArgumentException("A megadott PEM nem érvényes CSR.");
            }
            csr = req;
        } catch (Exception e) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: hibás CSR PEM (" + e.getMessage() + ")");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Malformed CSR");
        }

        // CSR aláírás ellenőrzése
        try {
            boolean validSig = csr.isSignatureValid(
                    new JcaContentVerifierProviderBuilder().setProvider("BC").build(csr.getSubjectPublicKeyInfo())
            );
            if (!validSig) {
                addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: érvénytelen CSR aláírás");
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid CSR signature");
            }
        } catch (ResponseStatusException rse) {
            throw rse;
        } catch (Exception e) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: CSR aláírás ellenőrzési hiba");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "CSR signature verification failed");
        }

        // CSR CN ellenőrzése
        String cn = extractCommonName(csr.getSubject());
        if (!clientId.equals(cn)) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: CN eltérés (CSR CN=" + cn + ")");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "CSR CN does not match client_id");
        }

        // (RSA-2048, e = 65537)
        PublicKey clientPubKey;
        try {
            clientPubKey = new JcaPEMKeyConverter().setProvider("BC").getPublicKey(csr.getSubjectPublicKeyInfo());
        } catch (Exception e) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: nyilvános kulcs konvertálási hiba");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid public key in CSR");
        }

        if (!(clientPubKey instanceof RSAPublicKey rsaPub)) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: nem RSA kulcs");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only RSA keys are allowed");
        }

        if (rsaPub.getModulus().bitLength() != 2048) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: kulcsméret nem 2048 bit (" + rsaPub.getModulus().bitLength() + ")");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Key must be RSA-2048");
        }

        if (!BigInteger.valueOf(65537).equals(rsaPub.getPublicExponent())) {
            addLog("ELUTASÍTVA (/issue) client_id=" + clientId + " - ok: exponens nem 65537 (" + rsaPub.getPublicExponent() + ")");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Public exponent must be 65537");
        }


        usedCodes.add(registrationCode);

        // X.509
        try {

            BigInteger serial = new BigInteger(65, secureRandom).setBit(64).abs();

            Instant now = Instant.now();
            Date notBefore = Date.from(now.minus(5, ChronoUnit.MINUTES));
            Date notAfter = Date.from(now.plus(30, ChronoUnit.DAYS));

            X500Name issuer = new X500Name(caCertificate.getSubjectX500Principal().getName());
            X500Name subject = new X500Name("CN=" + clientId);

            X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    issuer, serial, notBefore, notAfter, subject, clientPubKey
            );


            certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));

            certBuilder.addExtension(
                    Extension.keyUsage,
                    true,
                    new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment)
            );

            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                    .setProvider("BC")
                    .build(caPrivateKey);

            X509Certificate cert = new JcaX509CertificateConverter()
                    .setProvider("BC")
                    .getCertificate(certBuilder.build(signer));

            issuedSerialsByClient
                    .computeIfAbsent(clientId, k -> new CopyOnWriteArrayList<>())
                    .add(serial);

            String certPem = toPem(cert);
            addLog("KIADVA (/issue) client_id=" + clientId + ", serial=" + serial);
            return certPem;
        } catch (Exception e) {
            addLog("HIBA (/issue) client_id=" + clientId + " - " + e.getMessage());
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to issue certificate");
        }
    }

    public List<BigInteger> revokeClient(String clientId) {
        List<BigInteger> serials = issuedSerialsByClient.getOrDefault(clientId, Collections.emptyList());
        List<BigInteger> newlyRevoked = new ArrayList<>();
        Date now = new Date();

        for (BigInteger serial : serials) {
            if (revokedSerials.putIfAbsent(serial, now) == null) {
                newlyRevoked.add(serial);
            }
        }

        addLog("VISSZAVONVA (/control/revoke) client_id=" + clientId + ", serials=" + newlyRevoked);
        return newlyRevoked;
    }

    public String generateCrlPem() {
        try {
            X500Name issuer = new X500Name(caCertificate.getSubjectX500Principal().getName());
            Instant now = Instant.now();
            Date thisUpdate = Date.from(now);
            Date nextUpdate = Date.from(now.plus(10, ChronoUnit.MINUTES));

            X509v2CRLBuilder crlBuilder = new X509v2CRLBuilder(issuer, thisUpdate);
            crlBuilder.setNextUpdate(nextUpdate);

            for (Map.Entry<BigInteger, Date> entry : revokedSerials.entrySet()) {
                crlBuilder.addCRLEntry(entry.getKey(), entry.getValue(), CRLReason.keyCompromise);
            }

            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                    .setProvider("BC")
                    .build(caPrivateKey);

            X509CRLHolder crlHolder = crlBuilder.build(signer);
            X509CRL crl = new JcaX509CRLConverter().setProvider("BC").getCRL(crlHolder);

            return toPem(crl);
        } catch (Exception e) {
            addLog("HIBA (/crl) - " + e.getMessage());
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to generate CRL");
        }
    }

    public String getLogs() {
        return String.join("\n", logs);
    }

    private String extractCommonName(X500Name x500Name) {
        RDN[] rdns = x500Name.getRDNs(new ASN1ObjectIdentifier(BCStyle.CN.getId()));
        if (rdns.length == 0) {
            return null;
        }
        return IETFUtils.valueToString(rdns[0].getFirst().getValue());
    }

    private String toPem(Object obj) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(sw)) {
            pemWriter.writeObject(obj);
        }
        return sw.toString();
    }

    private void addLog(String message) {
        logs.add(Instant.now() + ", CA, " + message);
    }
}
