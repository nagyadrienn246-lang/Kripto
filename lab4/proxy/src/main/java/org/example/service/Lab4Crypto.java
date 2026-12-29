package org.example.service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;

public class Lab4Crypto {


    public static byte[] lp(byte[] data) {
        return ByteBuffer.allocate(4 + data.length).putInt(data.length).put(data).array();
    }

    public static byte[] lp(String s) {
        return lp(s.getBytes(StandardCharsets.UTF_8));
    }

    // Kézfogás-hash
    public static byte[] transcriptHash(String sessionId, String idA, String idB,
                                        byte[] helloPayload, byte[] ackPayload) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(lp("lab4-transcript"));
        sha.update(lp(sessionId));
        sha.update(lp(idA));
        sha.update(lp(idB));
        sha.update(lp(helloPayload));
        sha.update(lp(ackPayload));
        return sha.digest();
    }

    // HMAC-SHA256
    public static byte[] hmacSha256(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    // HKDF-SHA256 (RFC 5869)
    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, String info, int length) throws Exception {
        byte[] prk = hmacSha256(salt, ikm);
        byte[] infoBytes = info.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream okm = new ByteArrayOutputStream();
        byte[] t = new byte[0];
        for (int i = 1; okm.size() < length; i++) {
            ByteArrayOutputStream in = new ByteArrayOutputStream();
            in.write(t);
            in.write(infoBytes);
            in.write((byte) i);
            t = hmacSha256(prk, in.toByteArray());
            okm.write(t);
        }
        return Arrays.copyOf(okm.toByteArray(), length);
    }

    // msg / bye MAC tag: HMAC-SHA256(k_mac, LP(type) || LP(session_id) || ctr(8B) || IV || C)
    public static byte[] msgTag(byte[] kMac, String type, String sessionId, long ctr, byte[] iv, byte[] c) throws Exception {
        ByteArrayOutputStream in = new ByteArrayOutputStream();
        in.write(lp(type));
        in.write(lp(sessionId));
        in.write(ByteBuffer.allocate(8).putLong(ctr).array());
        in.write(iv);
        in.write(c);
        return hmacSha256(kMac, in.toByteArray());
    }

    // RSA-PSS aláírás (SHA-256, MGF1-SHA-256, 32 bájtos só)
    private static final PSSParameterSpec PSS_SPEC =
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);

    public static byte[] signPss(PrivateKey priv, byte[] data) throws Exception {
        Signature sig = Signature.getInstance("RSASSA-PSS");
        sig.setParameter(PSS_SPEC);
        sig.initSign(priv);
        sig.update(data);
        return sig.sign();
    }

    public static boolean verifyPss(PublicKey pub, byte[] data, byte[] signature) throws Exception {
        Signature sig = Signature.getInstance("RSASSA-PSS");
        sig.setParameter(PSS_SPEC);
        sig.initVerify(pub);
        sig.update(data);
        return sig.verify(signature);
    }
}
