package org.example.service;

import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.example.dto.Verify;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.*;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;

public class CertVerifier {

    public record VerifyResult(boolean valid, String reason) {
        public static VerifyResult ok() { return new VerifyResult(true, null); }
        public static VerifyResult fail(String reason) { return new VerifyResult(false, reason); }
    }

    public static VerifyResult verify(Verify verify) {
        String certPem = verify.getCert();
        String rootPem = verify.getRoot();
        String crlPem = verify.getCrl();
        String expectedId = verify.getExpected_id();
        Instant at = verify.getAt();

        try {
            Instant now = (at != null) ? at : Instant.now();
            Date nowDate = Date.from(now);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");

            X509Certificate root = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(rootPem.getBytes(StandardCharsets.UTF_8)));
            X509Certificate cert = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(certPem.getBytes(StandardCharsets.UTF_8)));

            // Kiadó == gyökér
            if (!cert.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
                return VerifyResult.fail("bad_signature");
            }
            try {
                cert.verify(root.getPublicKey());
            } catch (Exception e) {
                return VerifyResult.fail("bad_signature");
            }


            if (nowDate.before(cert.getNotBefore())) {
                return VerifyResult.fail("not_yet_valid");
            }


            if (nowDate.after(cert.getNotAfter())) {
                return VerifyResult.fail("expired");
            }


            if (cert.getBasicConstraints() != -1) {
                return VerifyResult.fail("not_end_entity");
            }


            boolean[] ku = cert.getKeyUsage();
            if (ku == null || ku.length < 3 || !ku[0] || !ku[2]) {
                return VerifyResult.fail("bad_key_usage");
            }


            if (!(cert.getPublicKey() instanceof RSAPublicKey rsa)
                    || rsa.getModulus().bitLength() != 2048
                    || !BigInteger.valueOf(65537).equals(rsa.getPublicExponent())) {
                return VerifyResult.fail("bad_key");
            }


            X500Name subject = new JcaX509CertificateHolder(cert).getSubject();
            RDN[] cns = subject.getRDNs(BCStyle.CN);
            String cn = cns.length > 0 ? IETFUtils.valueToString(cns[0].getFirst().getValue()) : null;
            if (expectedId == null || !expectedId.equals(cn)) {
                return VerifyResult.fail("wrong_name");
            }


            if (crlPem != null && !crlPem.isBlank()) {
                X509CRL crl;
                try {
                    crl = (X509CRL) cf.generateCRL(
                            new ByteArrayInputStream(crlPem.getBytes(StandardCharsets.UTF_8)));
                    crl.verify(root.getPublicKey());
                } catch (Exception e) {
                    return VerifyResult.fail("crl_invalid");
                }


                if (crl.getThisUpdate() == null || crl.getNextUpdate() == null
                        || nowDate.before(crl.getThisUpdate()) || nowDate.after(crl.getNextUpdate())) {
                    return VerifyResult.fail("crl_stale");
                }


                if (crl.isRevoked(cert)) {
                    return VerifyResult.fail("revoked");
                }
            }

            return VerifyResult.ok();
        } catch (Exception e) {
            return VerifyResult.fail("bad_signature");
        }
    }
}
