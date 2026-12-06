package org.example.service;

import lombok.AllArgsConstructor;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.example.CipherEngine;
import org.example.ReadConfig;
import org.example.dto.Algorithm;
import java.security.MessageDigest;
import tools.jackson.core.type.TypeReference;
import lombok.extern.slf4j.Slf4j;
import org.example.dto.MessageIn;
import org.example.model.Partner;
import org.example.model.SessionState;
import org.springframework.beans.factory.annotation.Value;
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
@AllArgsConstructor
public class ClientService {

    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final AlgorithmService algorithmService;
    private final RegisterService registerService;
    private final Map<String, SessionState> sessions = new ConcurrentHashMap<>();
    private String logok ="";

    public String startSession(String partnerId, Map<String,String> transfer) throws Exception {
        byte[] idBytes = new byte[8];
        new SecureRandom().nextBytes(idBytes);
        String sessionId = HexFormat.of().formatHex(idBytes);

        Partner partner = restClient.get()
                .uri(registerService.getCurrentKeyServerUrl() + "/lookup/{id}", partnerId)
                .retrieve()
                .body(Partner.class);

        if (partner == null || partner.getUrl() == null || partner.getPubkey() == null) {
            throw new IllegalStateException("A partner nem található vagy hiányos a KeyServeren: " + partnerId);
        }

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

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(new MessageIn("hello", registerService.getClientId(), state.getPartnerId(), sessionId, helloPayloadBase64))
                .retrieve()
                .toBodilessEntity();
        return sessionId;
    }

    @Async
    public void processEnvelope(MessageIn messageIn) throws Exception {
        String s = LocalDateTime.now() + ", Kliens: " + registerService.getClientId() + ", inbox, " + messageIn.toString();
        log.info(s);
        logok += s + "\n";
        switch (messageIn.getType()){
            case "hello" -> hello(messageIn);
            case "ack" -> ack(messageIn);
            case "halfsecret" -> halfsecret(messageIn);
            case "msg" -> msg(messageIn);
            case "bye" -> bye(messageIn);
        }
    }

    public void bye(MessageIn bye){
        String sessionId = bye.getSession_id();
        SessionState removed = sessions.remove(sessionId);
    }

    public void msg(MessageIn msg) throws Exception {
        String sessionId = msg.getSession_id();
        SessionState state = sessions.get(sessionId);
        if (state == null || state.getSharedKeyBytes() == null) {
            log.warn("Hiányzó session vagy kulcs az msg-nél: {}", sessionId);
            return;
        }

        String plaintext = decryptMsg(state, msg.getPayload());
        log.info("Dekódolt üzenet ({}): {}", msg.getFrom(), plaintext);
        checkAndLogTransfer(plaintext);

        if (!state.isInitiator()) {
            int replyNumber = state.getSentMessages() + 1;
            sendEncryptedMsg(state, sessionId, buildMessage(replyNumber));
            state.setSentMessages(replyNumber);
        } else {
              if (state.getSentMessages() < 2) {
                sendEncryptedMsg(state, sessionId, buildMessage(2));
                state.setSentMessages(2);
            } else {
                restClient.post()
                        .uri(state.getPartnerUrl() + "/inbox")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(new MessageIn("bye", registerService.getClientId() , state.getPartnerId(), msg.getSession_id(), ""))
                        .retrieve()
                        .toBodilessEntity();
                sessions.remove(sessionId);
                log.info("Session sikeresen lezárva (bye elküldve): {}", sessionId);
            }
        }
    }

    private void checkAndLogTransfer(String plaintext) {
        if (plaintext != null && plaintext.startsWith("OSSZEG=")) {
            String osszeg = null;
            String token = null;
            for (String part : plaintext.split(";")) {
                if (part.startsWith("OSSZEG=")) {
                    osszeg = part.substring("OSSZEG=".length()).trim();
                } else if (part.startsWith("TOKEN=")) {
                    token = part.substring("TOKEN=".length()).trim();
                }
            }
            if (osszeg != null && token != null) {
                String utalasLog = "UTALAS osszeg=" + osszeg + " token=" + token;
                log.info(utalasLog);
                logok += utalasLog + "\n";
            }
        }
    }

    public void halfsecret(MessageIn hs) throws Exception {
        SessionState state = sessions.get(hs.getSession_id());
        byte[] partnerSecret = decryptRsaOaep(registerService.getRsaKeyPair().getPrivate(), hs.getPayload());
        state.setPartnerHalfSecret(partnerSecret);

        if (!state.isInitiator()) {
            byte[] mySecret = randomBytes(32);
            state.setMyHalfSecret(mySecret);
            //kozos kulcs
            deriveSharedKey(state);

            String encryptedSecret = encryptRsaOaep(buildRsaPublicKey(state.getPartnerPublicKey()), mySecret);
            restClient.post()
                    .uri(state.getPartnerUrl() + "/inbox")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new MessageIn("halfsecret", registerService.getClientId() , state.getPartnerId(), hs.getSession_id(), encryptedSecret))
                    .retrieve()
                    .toBodilessEntity();
        } else {
            deriveSharedKey(state);

            sendEncryptedMsg(state, hs.getSession_id(), buildFirstInitiatorMessage(state));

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

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(new MessageIn("msg", registerService.getClientId() , state.getPartnerId(), sessionId, encryptMsg(state,message)))
                .retrieve()
                .toBodilessEntity();
    }

    // Üzenet titkosítása a saját CipherEngine-eddel: IV || ciphertext -> Base64
    private String encryptMsg(SessionState state, String plaintext) throws Exception {
        Algorithm algo = state.getChosenAlgo();

        // 1. Véletlen IV generálása (blocksize bájt, ECB esetén null vagy üres)
        byte[] iv = "ECB".equalsIgnoreCase(algo.getMode()) ? new byte[0] : randomBytes(algo.getBlocksize());

        // 2. ReadConfig.Config összeállítása a közös kulccsal és az új IV-vel
        ReadConfig.Config config = new ReadConfig.Config();
        config.setCipher(algo.getCipher());
        config.setBlocksize(algo.getBlocksize());
        config.setMode(algo.getMode());
        config.setPadding(algo.getPadding());
        config.setKeyBase64(Base64.getEncoder().encodeToString(state.getSharedKeyBytes())); // Ha byte[] típusú a key a Configban, akkor simán state.getSharedKeyBytes()!
        config.setIvBase64(Base64.getEncoder().encodeToString(iv));                         // Ha byte[] típusú az iv, akkor simán iv!

        // 3. Titkosítás a 2. laboros CipherEngine-nel
        CipherEngine engine = new CipherEngine(config);
        byte[] ciphertext = engine.encrypt(plaintext.getBytes(StandardCharsets.UTF_8));

        // 4. IV || ciphertext összefűzése és Base64 kódolása
        byte[] combined = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    // Beérkező msg visszafejtése a saját CipherEngine-eddel
    private String decryptMsg(SessionState state, String base64Payload) throws Exception {
        Algorithm algo = state.getChosenAlgo();
        byte[] combined = Base64.getDecoder().decode(base64Payload);

        // 1. IV leválasztása az elejéről (blocksize bájt)
        int ivLen = "ECB".equalsIgnoreCase(algo.getMode()) ? 0 : algo.getBlocksize();
        byte[] iv = Arrays.copyOfRange(combined, 0, ivLen);
        byte[] ciphertext = Arrays.copyOfRange(combined, ivLen, combined.length);

        // 2. Config összeállítása a kinyert IV-vel
        ReadConfig.Config config = new ReadConfig.Config();
        config.setCipher(algo.getCipher());
        config.setBlocksize(algo.getBlocksize());
        config.setMode(algo.getMode());
        config.setPadding(algo.getPadding());
        config.setKeyBase64(Base64.getEncoder().encodeToString(state.getSharedKeyBytes()));
        config.setIvBase64(Base64.getEncoder().encodeToString(iv));

        // 3. Visszafejtés a 2. laboros CipherEngine-nel
        CipherEngine engine = new CipherEngine(config);
        byte[] plaintextBytes = engine.decrypt(ciphertext);
        return new String(plaintextBytes, StandardCharsets.UTF_8);
    }

    public void ack(MessageIn ack) throws Exception {
        SessionState state = sessions.get(ack.getSession_id());
        Map<String, Object> payload = decodeJson(ack.getPayload());
        Algorithm chosen =  objectMapper.convertValue(payload.get("chosen"), Algorithm.class);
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
            restClient.post()
                    .uri(state.getPartnerUrl() + "/inbox")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new MessageIn("bye", registerService.getClientId() , state.getPartnerId(), ack.getSession_id(), ""))
                    .retrieve()
                    .toBodilessEntity();
            sessions.remove(ack.getSession_id());
            return;
        }

        state.setChosenAlgo(chosen);
        byte[] mySecret = randomBytes(32);
        state.setMyHalfSecret(mySecret);

        String encryptedSecret = encryptRsaOaep(buildRsaPublicKey(state.getPartnerPublicKey()), mySecret);
        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(new MessageIn("halfsecret", registerService.getClientId() , state.getPartnerId(), ack.getSession_id(), encryptedSecret))
                .retrieve()
                .toBodilessEntity();
        }

    public void hello(MessageIn hello) throws Exception {
        String partnerId = hello.getFrom();
        String sessionId = hello.getSession_id();

        Partner partner = restClient.get()
                .uri(registerService.getCurrentKeyServerUrl() + "/lookup/" + partnerId)
                .retrieve()
                .body(Partner.class);

        if (partner == null || partner.getUrl() == null || partner.getPubkey() == null) {
            throw new IllegalStateException("A partner nem található vagy hiányos a KeyServeren: " + partnerId);
        }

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


        restClient.post()
                .uri(partner.getUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(ackEnvelope)
                .retrieve()
                .toBodilessEntity();
    }

    public String getLog(){
        return logok;
    }

    private void deriveSharedKey(SessionState state) throws Exception {
        byte[] keyB,keyA;
        if (state.isInitiator()) {
            keyA = state.getMyHalfSecret();
            keyB = state.getPartnerHalfSecret();
        }else{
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
    }

    private int getKeyLengthBytes(String cipher) {
        return switch (cipher.toUpperCase()) {
            case "AES-128" -> 16;
            case "AES-192" -> 24;
            case "AES-256" -> 32;
            case "DES" -> 8;
            case "3DES" -> 24;
            case "VIGENERE-BIN", "CUSTOM" -> 16; // Legfeljebb 32 bájt (ezt írd le a README-be!)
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

    private String encryptRsaOaep(PublicKey publicKey, byte[] data) throws Exception {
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

    private byte[] decryptRsaOaep(PrivateKey privateKey, String base64Ciphertext) throws Exception {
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
        String base = "Ez a(z) " + index + ". titkositott uzenet a kliensitol (" + registerService.getClientId()  + "). ";
        while (base.length() < 260) {
            base += "jhblhjhn vjh vg ";
        }
        return base;
    }
}
