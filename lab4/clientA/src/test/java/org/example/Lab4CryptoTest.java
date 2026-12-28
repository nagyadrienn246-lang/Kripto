package org.example;

import org.example.service.Lab4Crypto;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;

class Lab4CryptoTest {

    private static final String SESSION_ID = "9f86d081884c7d65";
    private static final String ID_A = "azim1234-1";
    private static final String ID_B = "xyam0321-2";

    private static final String HELLO_PAYLOAD =
            "{\"algorithms\":[{\"cipher\":\"AES-128\",\"blocksize\":16,\"mode\":\"CBC\",\"padding\":\"SF\"}],\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}";

    private static final String ACK_PAYLOAD =
            "{\"algorithms\":[{\"cipher\":\"AES-128\",\"blocksize\":16,\"mode\":\"CBC\",\"padding\":\"SF\"}],\"chosen\":{\"cipher\":\"AES-128\",\"blocksize\":16,\"mode\":\"CBC\",\"padding\":\"SF\"},\"nonce\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"}";

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void testVectors_TH_HKDF_and_MAC() throws Exception {
        // 1. Transcript Hash (TH)
        byte[] th = Lab4Crypto.transcriptHash(
                SESSION_ID,
                ID_A,
                ID_B,
                HELLO_PAYLOAD.getBytes(StandardCharsets.UTF_8),
                ACK_PAYLOAD.getBytes(StandardCharsets.UTF_8)
        );
        assertEquals(
                "8220797c5b2061a2b6295327faebc9bfbb4c6c252c7ff78d76988daf0d3a12ae",
                HEX.formatHex(th),
                "TH nem egyezik a tesztvektorral"
        );

        // 2. IKM = key_A (00..1f) || key_B (20..3f)
        byte[] ikm = new byte[64];
        for (int i = 0; i < 64; i++) {
            ikm[i] = (byte) i;
        }

        // 3. HKDF-SHA256 irányonkénti kulcsok
        byte[] kEncAB = Lab4Crypto.hkdfSha256(ikm, th, "lab4 enc A->B", 16);
        byte[] kMacAB = Lab4Crypto.hkdfSha256(ikm, th, "lab4 mac A->B", 32);
        byte[] kEncBA = Lab4Crypto.hkdfSha256(ikm, th, "lab4 enc B->A", 16);
        byte[] kMacBA = Lab4Crypto.hkdfSha256(ikm, th, "lab4 mac B->A", 32);

        assertEquals(
                "cf91e9960267cdd5d5942aeb940268cf",
                HEX.formatHex(kEncAB),
                "k_enc(A->B) nem egyezik"
        );
        assertEquals(
                "011df8c3c7867e0bebbdf46a7c2afe86bd24cf688aa4da154b4317d3a394e775",
                HEX.formatHex(kMacAB),
                "k_mac(A->B) nem egyezik"
        );
        assertEquals(
                "f3c3f5ef088ddf260fb2f5d9feb1348d",
                HEX.formatHex(kEncBA),
                "k_enc(B->A) nem egyezik"
        );
        assertEquals(
                "2cd95f9b9f4a6cd69eabb07a3cc6e2927149132f75790e2a6bb1ab0657716061",
                HEX.formatHex(kMacBA),
                "k_mac(B->A) nem egyezik"
        );

        // 4. MAC példa (A->B, type=msg, ctr=0, IV=00..0f, C=16x aa)
        byte[] iv = new byte[16];
        for (int i = 0; i < 16; i++) {
            iv[i] = (byte) i;
        }
        byte[] c = new byte[16];
        Arrays.fill(c, (byte) 0xaa);

        byte[] tag = Lab4Crypto.msgTag(kMacAB, "msg", SESSION_ID, 0L, iv, c);
        assertEquals(
                "fe1d445c518cfa6bf24ab8e528d2dcb125dd82a366a096eae22ca4babe03f065",
                HEX.formatHex(tag),
                "MAC tag nem egyezik a tesztvektorral"
        );
    }
}
