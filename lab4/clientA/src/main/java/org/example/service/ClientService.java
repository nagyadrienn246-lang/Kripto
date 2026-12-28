package org.example.service;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import lombok.RequiredArgsConstructor;
import org.example.CipherEngine;
import org.example.ReadConfig;
import org.example.dto.Algorithm;
import java.security.MessageDigest;
import tools.jackson.core.type.TypeReference;
import lombok.extern.slf4j.Slf4j;
import org.example.dto.MessageIn;
import org.example.model.Partner;
import org.example.model.SessionState;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;

import java.nio.charset.StandardCharsets;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
@Slf4j
@RequiredArgsConstructor
public class ClientService {

    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final AlgorithmService algorithmService;
    private final RegisterService registerService;
    private final Map<String, SessionState> sessions = new ConcurrentHashMap<>();
    private final StringBuffer logok = new StringBuffer();

    private void appendLog(String sessionId, String event) {
        String sid = (sessionId == null || sessionId.isBlank()) ? "-" : sessionId;
        String line = LocalDateTime.now() + ", Kliens: " + registerService.getClientId() + ", session_id: " + sid + ", " + event;
        log.info(line);
        logok.append(line).append("\n");
    }

    public String startSession(String partnerId, Map<String, String> transfer) throws Exception {
        byte[] idBytes = new byte[8];
        new SecureRandom().nextBytes(idBytes);
        String sessionId = HexFormat.of().formatHex(idBytes);

        appendLog(sessionId, "start session, peer: " + partnerId + ", transfer: " + transfer);

        appendLog(sessionId, "kulcsserver lekerdezes (GET /lookup/" + partnerId + ")");
        Partner partner = restClient.get()
                .uri(registerService.getCurrentKeyServerUrl() + "/lookup/{id}", partnerId)
                .retrieve()
                .body(Partner.class);

        if (partner == null || partner.getUrl() == null || partner.getPubkey() == null) {
            throw new IllegalStateException("A partner nem található vagy hiányos a KeyServeren: " + partnerId);
        }
        appendLog(sessionId, "lekerdezes eredmeny, partner url: " + partner.getUrl() + ", pubkey: " + partner.getPubkey());

        SessionState state = new SessionState();
        state.setInitiator(true);
        state.setPartnerId(partnerId);
        state.setPartnerUrl(partner.getUrl());
        state.setPartnerPublicKey(partner.getPubkey());
        state.setTransfer(transfer);
        sessions.put(sessionId, state);

        Map<String, Object> helloBody = Map.of(
                "algorithms", algorithmService.getSupportedAlgorithms()
        );
        String helloPayloadBase64 = Base64.getEncoder().encodeToString(
                objectMapper.writeValueAsBytes(helloBody)
        );

        MessageIn helloEnvelope = new MessageIn("hello", registerService.getClientId(), state.getPartnerId(), sessionId, helloPayloadBase64);
        appendLog(sessionId, "kuldes, " + helloEnvelope);

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(helloEnvelope)
                .retrieve()
                .toBodilessEntity();
        return sessionId;
    }

    @Async
    public void processEnvelope(MessageIn messageIn) throws Exception {
        appendLog(messageIn.getSession_id(), "fogadas, " + messageIn);
        switch (messageIn.getType()) {
            case "hello" -> hello(messageIn);
            case "ack" -> ack(messageIn);
            case "halfsecret" -> halfsecret(messageIn);
            case "msg" -> msg(messageIn);
            case "bye" -> bye(messageIn);
        }
    }

    public void bye(MessageIn bye) {
        String sessionId = bye.getSession_id();
        sessions.remove(sessionId);
        appendLog(sessionId, "session lezarva (bye fogadva)");
    }

    public void msg(MessageIn msg) throws Exception {
        String sessionId = msg.getSession_id();
        SessionState state = sessions.get(sessionId);
        if (state == null || state.getSharedKeyBytes() == null) {
            appendLog(sessionId, "figyelmeztetes: hianyzo session vagy kulcs az msg-nel");
            return;
        }

        String plaintext = decryptMsg(state, sessionId, msg.getPayload());
        checkAndLogTransfer(sessionId, plaintext);

        if (!state.isInitiator()) {
            int replyNumber = state.getSentMessages() + 1;
            sendEncryptedMsg(state, sessionId, buildMessage(replyNumber));
            state.setSentMessages(replyNumber);
        } else {
            if (state.getSentMessages() < 2) {
                sendEncryptedMsg(state, sessionId, buildMessage(2));
                state.setSentMessages(2);
            } else {
                MessageIn byeEnvelope = new MessageIn("bye", registerService.getClientId(), state.getPartnerId(), msg.getSession_id(), "");
                appendLog(sessionId, "kuldes, " + byeEnvelope);
                restClient.post()
                        .uri(state.getPartnerUrl() + "/inbox")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(byeEnvelope)
                        .retrieve()
                        .toBodilessEntity();
                sessions.remove(sessionId);
                appendLog(sessionId, "session sikeresen lezarva (bye elkuldve)");
            }
        }
    }

    public void checkAndLogTransfer(String sessionId, String plaintext) {
        if (plaintext != null && plaintext.startsWith("OSSZEG=")) {
            String osszeg = null;
            String token = null;
            String megjegyzes = null;
            for (String part : plaintext.split(";")) {
                if (part.startsWith("OSSZEG=")) {
                    osszeg = part.substring("OSSZEG=".length()).trim();
                } else if (part.startsWith("TOKEN=")) {
                    token = part.substring("TOKEN=".length()).trim();
                } else if (part.startsWith("MEGJEGYZES=")) {
                    megjegyzes = part.substring("MEGJEGYZES=".length()).trim();
                }
            }
            if (osszeg != null && token != null) {
                appendLog(sessionId, "UTALAS osszeg=" + osszeg + " token=" + token + " megjegyzes=" + megjegyzes);
                return;
            }
        }
        appendLog(sessionId, "dekodolt uzenet: " + plaintext);
    }

    public void halfsecret(MessageIn hs) throws Exception {
        String sessionId = hs.getSession_id();
        SessionState state = sessions.get(sessionId);
        byte[] partnerSecret = decryptRsaOaep(registerService.getRsaKeyPair().getPrivate(), hs.getPayload());
        state.setPartnerHalfSecret(partnerSecret);
        appendLog(sessionId, "partner feltitok visszafejtve: " + HexFormat.of().formatHex(partnerSecret));

        if (!state.isInitiator()) {
            byte[] mySecret = randomBytes(32);
            state.setMyHalfSecret(mySecret);
            appendLog(sessionId, "sajat feltitok generalva: " + HexFormat.of().formatHex(mySecret));

            deriveSharedKey(state, sessionId);

            String encryptedSecret = encryptRsaOaep(buildRsaPublicKey(state.getPartnerPublicKey()), mySecret);
            MessageIn hsEnvelope = new MessageIn("halfsecret", registerService.getClientId(), state.getPartnerId(), sessionId, encryptedSecret);
            appendLog(sessionId, "kuldes, " + hsEnvelope);

            restClient.post()
                    .uri(state.getPartnerUrl() + "/inbox")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(hsEnvelope)
                    .retrieve()
                    .toBodilessEntity();
        } else {
            deriveSharedKey(state, sessionId);

            sendEncryptedMsg(state, sessionId, buildFirstInitiatorMessage(state));

            state.setSentMessages(1);
        }
    }

    private String buildFirstInitiatorMessage(SessionState state) {
        Map<String, String> transfer = state.getTransfer();
        if (transfer != null && transfer.get("amount") != null && transfer.get("token") != null) {
            String amountPadded = String.format("%09d", Long.parseLong(transfer.get("amount").trim()));
            return String.format(
                    "OSSZEG=%s;TOKEN=%s;MEGJEGYZES=Utalas a 3. laborban",
                    amountPadded,
                    transfer.get("token").trim()
            );
        }
        return buildMessage(1);
    }

    public void sendEncryptedMsg(SessionState state, String sessionId, String message) throws Exception {
        String encryptedPayload = encryptMsg(state, sessionId, message);
        MessageIn msgEnvelope = new MessageIn("msg", registerService.getClientId(), state.getPartnerId(), sessionId, encryptedPayload);
        appendLog(sessionId, "kuldes, " + msgEnvelope);

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(msgEnvelope)
                .retrieve()
                .toBodilessEntity();
    }

    //cipherengine
    private String encryptMsg(SessionState state, String sessionId, String plaintext) throws Exception {
        Algorithm algo = state.getChosenAlgo();

        byte[] iv = "ECB".equalsIgnoreCase(algo.getMode()) ? new byte[0] : randomBytes(algo.getBlocksize());

        ReadConfig.Config config = new ReadConfig.Config();
        config.setCipher(algo.getCipher());
        config.setBlocksize(algo.getBlocksize());
        config.setMode(algo.getMode());
        config.setPadding(algo.getPadding());
        config.setKeyBase64(Base64.getEncoder().encodeToString(state.getSharedKeyBytes()));
        config.setIvBase64(Base64.getEncoder().encodeToString(iv));

        CipherEngine engine = new CipherEngine(config);
        byte[] ciphertext = engine.encrypt(plaintext.getBytes(StandardCharsets.UTF_8));

        byte[] combined = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

        String base64Cipher = Base64.getEncoder().encodeToString(combined);
        appendLog(sessionId, "titkositas elotti szoveg: [" + plaintext + "] | titkositas utani szoveg (base64): " + base64Cipher);
        return base64Cipher;
    }

    private String decryptMsg(SessionState state, String sessionId, String base64Payload) throws Exception {
        Algorithm algo = state.getChosenAlgo();
        byte[] combined = Base64.getDecoder().decode(base64Payload);

        int ivLen = "ECB".equalsIgnoreCase(algo.getMode()) ? 0 : algo.getBlocksize();
        byte[] iv = Arrays.copyOfRange(combined, 0, ivLen);
        byte[] ciphertext = Arrays.copyOfRange(combined, ivLen, combined.length);

        ReadConfig.Config config = new ReadConfig.Config();
        config.setCipher(algo.getCipher());
        config.setBlocksize(algo.getBlocksize());
        config.setMode(algo.getMode());
        config.setPadding(algo.getPadding());
        config.setKeyBase64(Base64.getEncoder().encodeToString(state.getSharedKeyBytes()));
        config.setIvBase64(Base64.getEncoder().encodeToString(iv));

        CipherEngine engine = new CipherEngine(config);
        byte[] plaintextBytes = engine.decrypt(ciphertext);
        String plaintext = new String(plaintextBytes, StandardCharsets.UTF_8);

        appendLog(sessionId, "visszafejtes elotti szoveg (base64): " + base64Payload + " | visszafejtes utani szoveg: [" + plaintext + "]");
        return plaintext;
    }

    public void ack(MessageIn ack) throws Exception {
        String sessionId = ack.getSession_id();
        SessionState state = sessions.get(sessionId);
        Map<String, Object> payload = decodeJson(ack.getPayload());
        Algorithm chosen = objectMapper.convertValue(payload.get("chosen"), Algorithm.class);
        List<Algorithm> responderAlgos = objectMapper.convertValue(
                payload.get("algorithms"),
                new TypeReference<List<Algorithm>>() {}
        );

        Algorithm expected = null;
        for (Algorithm myAlgo : algorithmService.getSupportedAlgorithms()) {
            if (responderAlgos != null && responderAlgos.contains(myAlgo)) {
                expected = myAlgo;
                break;
            }
        }

        if (chosen == null || !chosen.equals(expected)) {
            appendLog(sessionId, "hibas algoritmus valasztas az ack-ban, bye kuldese");
            MessageIn byeEnvelope = new MessageIn("bye", registerService.getClientId(), state.getPartnerId(), sessionId, "");
            appendLog(sessionId, "kuldes, " + byeEnvelope);
            restClient.post()
                    .uri(state.getPartnerUrl() + "/inbox")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(byeEnvelope)
                    .retrieve()
                    .toBodilessEntity();
            sessions.remove(sessionId);
            return;
        }

        state.setChosenAlgo(chosen);
        appendLog(sessionId, "egyeztetett algoritmus elfogadva: " + chosen);

        byte[] mySecret = randomBytes(32);
        state.setMyHalfSecret(mySecret);
        appendLog(sessionId, "sajat feltitok generalva: " + HexFormat.of().formatHex(mySecret));

        String encryptedSecret = encryptRsaOaep(buildRsaPublicKey(state.getPartnerPublicKey()), mySecret);
        MessageIn hsEnvelope = new MessageIn("halfsecret", registerService.getClientId(), state.getPartnerId(), sessionId, encryptedSecret);
        appendLog(sessionId, "kuldes, " + hsEnvelope);

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(hsEnvelope)
                .retrieve()
                .toBodilessEntity();
    }

    public void hello(MessageIn hello) throws Exception {
        String partnerId = hello.getFrom();
        String sessionId = hello.getSession_id();

        appendLog(sessionId, "kulcsserver lekerdezes (GET /lookup/" + partnerId + ")");
        Partner partner = restClient.get()
                .uri(registerService.getCurrentKeyServerUrl() + "/lookup/" + partnerId)
                .retrieve()
                .body(Partner.class);

        if (partner == null || partner.getUrl() == null || partner.getPubkey() == null) {
            throw new IllegalStateException("A partner nem található vagy hiányos a KeyServeren: " + partnerId);
        }
        appendLog(sessionId, "lekerdezes eredmeny, partner url: " + partner.getUrl() + ", pubkey: " + partner.getPubkey());

        Map<String, Object> helloMap = decodeJson(hello.getPayload());

        List<Algorithm> initiatorAlgos = objectMapper.convertValue(
                helloMap.get("algorithms"),
                new TypeReference<List<Algorithm>>() {}
        );

        SessionState state = new SessionState();
        state.setInitiator(false);
        state.setPartnerId(partnerId);
        state.setPartnerUrl(partner.getUrl());
        state.setPartnerPublicKey(partner.getPubkey());
        Algorithm chosen = algorithmService.chooseAlgorithm(initiatorAlgos);
        state.setChosenAlgo(chosen);
        sessions.put(sessionId, state);

        appendLog(sessionId, "egyeztetett algoritmus kivalasztva: " + chosen);

        Map<String, Object> ackData = new HashMap<>();
        ackData.put("algorithms", algorithmService.getSupportedAlgorithms());
        ackData.put("chosen", chosen);

        String ackBase64 = Base64.getEncoder().encodeToString(
                objectMapper.writeValueAsBytes(ackData)
        );

        MessageIn ackEnvelope = new MessageIn(
                "ack",
                registerService.getClientId(),
                partnerId,
                sessionId,
                ackBase64
        );
        appendLog(sessionId, "kuldes, " + ackEnvelope);

        restClient.post()
                .uri(partner.getUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(ackEnvelope)
                .retrieve()
                .toBodilessEntity();
    }

    public String getLog() {
        return logok.toString();
    }

     public void deriveSharedKey(SessionState state, String sessionId) throws Exception {
        byte[] keyB, keyA;
        if (state.isInitiator()) {
            keyA = state.getMyHalfSecret();
            keyB = state.getPartnerHalfSecret();
        } else {
            keyA = state.getPartnerHalfSecret();
            keyB = state.getMyHalfSecret();
        }
        int keyLength = getKeyLengthBytes(state.getChosenAlgo().getCipher());

        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update(keyA);
        sha256.update(keyB);
        byte[] fullHash = sha256.digest();
        byte[] derivedKey = Arrays.copyOf(fullHash, keyLength);
        state.setSharedKeyBytes(derivedKey);

        appendLog(sessionId, "kozos szimmetrikus kulcs: " + HexFormat.of().formatHex(derivedKey));
    }

    private int getKeyLengthBytes(String cipher) {
        return switch (cipher.toUpperCase()) {
            case "AES-128" -> 16;
            case "AES-192" -> 24;
            case "AES-256" -> 32;
            case "DES" -> 8;
            case "3DES" -> 24;
            case "VIGENERE-BIN", "CUSTOM" -> 16;
            default -> throw new IllegalArgumentException("Ismeretlen titkosító algoritmus: " + cipher);
        };
    }

    private Map<String, Object> decodeJson(String base64Payload) throws Exception {
        byte[] decodedBytes = Base64.getDecoder().decode(base64Payload);
        String json = new String(decodedBytes, StandardCharsets.UTF_8);
        return objectMapper.readValue(json, new TypeReference<>() {});
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    public String encryptRsaOaep(PublicKey publicKey, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepParams);
        byte[] encrypted = cipher.doFinal(data);
        return Base64.getEncoder().encodeToString(encrypted);
    }

    public byte[] decryptRsaOaep(PrivateKey privateKey, String base64Ciphertext) throws Exception {
        byte[] cipherBytes = Base64.getDecoder().decode(base64Ciphertext);
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );
        cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepParams);
        return cipher.doFinal(cipherBytes);
    }

    private PublicKey buildRsaPublicKey(Map<String, String> pubkey) throws Exception {
        byte[] nBytes = Base64.getDecoder().decode(pubkey.get("n"));
        byte[] eBytes = Base64.getDecoder().decode(pubkey.get("e"));

        BigInteger modulus = new BigInteger(1, nBytes);
        BigInteger exponent = new BigInteger(1, eBytes);

        RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, exponent);
        KeyFactory factory = KeyFactory.getInstance("RSA");
        return factory.generatePublic(spec);
    }

    private String buildMessage(int index) {
        String base = "Ez a(z) " + index + ". titkositott uzenet a kliensitol (" + registerService.getClientId() + "). ";
        while (base.length() < 260) {
            base += "jhblhjhn vjh vg ";
        }
        return base;
    }
}