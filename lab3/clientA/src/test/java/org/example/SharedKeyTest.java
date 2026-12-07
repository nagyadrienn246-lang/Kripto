package org.example;
import org.example.dto.Algorithm;
import org.example.dto.MessageIn;
import org.example.model.SessionState;
import org.example.service.AlgorithmService;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.ObjectMapper;
import org.example.service.ClientService;
import org.example.service.RegisterService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class SharedKeyTest {
    private ClientService clientService;
    @Autowired
    private AlgorithmService algoService;

    @BeforeEach
    void setUp() throws Exception {
        algoService = new AlgorithmService(List.of(
                new Algorithm("AES-256", 16, "CTR", "SF"),
                new Algorithm("AES-128", 16, "CBC", "SF"),
                new Algorithm("VIGENERE-BIN", 8, "ECB", "SF")
        ));
        RegisterService registerService = new RegisterService(null);
        clientService = new ClientService(null, new ObjectMapper(), null, registerService);
    }

    @Test
    void testRsaOaepRoundTrip() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        KeyPair kp = kpg.generateKeyPair();

        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);

        String encryptedBase64 = clientService.encryptRsaOaep(kp.getPublic(), secret);
        byte[] decrypted = clientService.decryptRsaOaep(kp.getPrivate(), encryptedBase64);

        assertArrayEquals(secret, decrypted);
    }

    @Test
    void testSharedKeyTestVector() throws Exception {
        byte[] keyA = new byte[32];
        byte[] keyB = new byte[32];
        for (int i = 0; i < 32; i++) {
            keyA[i] = (byte) i;          // 00 01 02 ... 1f
            keyB[i] = (byte) (0x20 + i); // 20 21 22 ... 3f
        }

        // SHA-256
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update(keyA);
        sha256.update(keyB);
        assertEquals(
                "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
                HexFormat.of().formatHex(sha256.digest())
        );

        // AES-128
        SessionState state = new SessionState();
        state.setInitiator(true);
        state.setMyHalfSecret(keyA);
        state.setPartnerHalfSecret(keyB);
        state.setChosenAlgo(new Algorithm("AES-128", 16, "CBC", "SF"));

        clientService.deriveSharedKey(state, "test-session");

        assertEquals(16, state.getSharedKeyBytes().length);
        assertEquals(
                "fdeab9acf3710362bd2658cdc9a29e8f",
                HexFormat.of().formatHex(state.getSharedKeyBytes())
        );
    }

    @Test
    void testAlgorithmSelectionWithAndWithoutMatch() throws Exception {
        Algorithm aes128 = new Algorithm("AES-128", 16, "CBC", "SF");
        Algorithm aes256 = new Algorithm("AES-256", 16, "CTR", "SF");
        Algorithm ismeretlen = new Algorithm("UNKNOWN-CIPHER", 16, "CBC", "SF");

        Algorithm chosen = algoService.chooseAlgorithm(List.of(ismeretlen, aes128, aes256));
        assertEquals(aes128, chosen);

        try {
            Algorithm noMatch = algoService.chooseAlgorithm(List.of(ismeretlen));
            assertNull(noMatch);
        } catch (Exception expected) {
            assertNotNull(expected);
        }
    }

    @Test
    void testEnvelopeAndTransferParsing() throws Exception {
        String envelopeJson = """
                {
                  "type": "msg",
                  "from": "xyam0321-2",
                  "to": "xyam0321-1",
                  "session_id": "a1b2c3d4e5f60718",
                  "payload": "dGVzdA=="
                }
                """;
        ObjectMapper objectMapper = new ObjectMapper();
        MessageIn envelope = objectMapper.readValue(envelopeJson, MessageIn.class);
        assertEquals("msg", envelope.getType());
        assertEquals("xyam0321-2", envelope.getFrom());
        assertEquals("xyam0321-1", envelope.getTo());
        assertEquals("a1b2c3d4e5f60718", envelope.getSession_id());
        assertTrue(envelope.isTypeValid());


        clientService.checkAndLogTransfer("a1b2c3d4e5f60718", "OSSZEG=000000100;TOKEN=3f9a1c0b7d2e4a65;MEGJEGYZES=Utalas a 3. laborban");
        String logs = clientService.getLog();
        assertTrue(logs.contains("UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65"));
    }
}
