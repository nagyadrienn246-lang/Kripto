package org.example.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.example.CipherEngine;
import org.example.ReadConfig;
import org.example.dto.Algorithm;
import org.example.dto.MessageIn;
import org.example.dto.Verify;
import org.example.model.Partner;
import org.example.model.SessionState;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.time.Instant;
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

    //crl es ellenorzes
    private PublicKey verifyAndExtractPartnerKey(String sessionId, Partner partner, String expectedPartnerId) {
        if (partner == null || partner.getUrl() == null || partner.getCert() == null) {
            appendLog(sessionId, "HIBA: partner hianyos a KeyServeren: " + expectedPartnerId);
            return null;
        }

        String crlPem;
        try {
            crlPem = restClient.get()
                    .uri(registerService.getCurrentCaUrl() + "/crl")
                    .retrieve()
                    .body(String.class);
        } catch (Exception e) {
            appendLog(sessionId, "HIBA: nem sikerult letolteni a CRL-t: " + e.getMessage());
            return null;
        }

        Verify v = new Verify(partner.getCert(), registerService.getRootCaPem(), crlPem, expectedPartnerId, Instant.now());

        CertVerifier.VerifyResult result = CertVerifier.verify(v);

        if (!result.valid()) {
            appendLog(sessionId, "HIBA: partner tanusitvany ervenytelen (" + expectedPartnerId + "), ok: " + result.reason());
            return null;
        }

        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(partner.getCert().getBytes(StandardCharsets.UTF_8)));
            return cert.getPublicKey();
        } catch (Exception e) {
            appendLog(sessionId, "HIBA: kulcs kinyerese sikertelen a tanusitvanybol: " + e.getMessage());
            return null;
        }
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

        PublicKey partnerPubKey = verifyAndExtractPartnerKey(sessionId, partner, partnerId);
        if (partnerPubKey == null) {
            throw new SecurityException("Partner certificate verification failed for " + partnerId);
        }
        appendLog(sessionId, "partner tanusitvany OK, url: " + partner.getUrl());

        // hello payload: algorithms + 32 bájtos random nonce (base64)
        byte[] nonce = randomBytes(32);
        Map<String, Object> helloBody = new LinkedHashMap<>();
        helloBody.put("algorithms", algorithmService.getSupportedAlgorithms());
        helloBody.put("nonce", Base64.getEncoder().encodeToString(nonce));

        byte[] helloBytes = objectMapper.writeValueAsBytes(helloBody);
        String helloPayloadBase64 = Base64.getEncoder().encodeToString(helloBytes);

        SessionState state = new SessionState();
        state.setInitiator(true);
        state.setPartnerId(partnerId);
        state.setPartnerUrl(partner.getUrl());
        state.setPartnerPublicKey(partnerPubKey);
        state.setTransfer(transfer);
        state.setHelloPayloadBytes(helloBytes); // nyers bájtok újrakódolás nélkül
        sessions.put(sessionId, state);

        MessageIn helloEnvelope = new MessageIn("hello", registerService.getClientId(), partnerId, sessionId, helloPayloadBase64);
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

    public void hello(MessageIn hello) throws Exception {
        String partnerId = hello.getFrom();
        String sessionId = hello.getSession_id();

        appendLog(sessionId, "kulcsserver lekerdezes (GET /lookup/" + partnerId + ")");
        Partner partner = restClient.get()
                .uri(registerService.getCurrentKeyServerUrl() + "/lookup/" + partnerId)
                .retrieve()
                .body(Partner.class);

        PublicKey partnerPubKey = verifyAndExtractPartnerKey(sessionId, partner, partnerId);
        if (partnerPubKey == null) {
            appendLog(sessionId, "session megszakitva a hello-nal (ervenytelen partner tanusitvany)");
            return;
        }
        appendLog(sessionId, "partner tanusitvany OK, url: " + partner.getUrl());

        byte[] helloBytes = Base64.getDecoder().decode(hello.getPayload());
        Map<String, Object> helloMap = objectMapper.readValue(
                new String(helloBytes, StandardCharsets.UTF_8),
                new TypeReference<>() {}
        );

        List<Algorithm> initiatorAlgos = objectMapper.convertValue(
                helloMap.get("algorithms"),
                new TypeReference<List<Algorithm>>() {}
        );

        Algorithm chosen = algorithmService.chooseAlgorithm(initiatorAlgos);
        appendLog(sessionId, "egyeztetett algoritmus kivalasztva: " + chosen);

        // ack payload: algorithms + chosen + 32 bájtos random nonce (base64)
        byte[] nonce = randomBytes(32);
        Map<String, Object> ackData = new LinkedHashMap<>();
        ackData.put("algorithms", algorithmService.getSupportedAlgorithms());
        ackData.put("chosen", chosen);
        ackData.put("nonce", Base64.getEncoder().encodeToString(nonce));

        byte[] ackBytes = objectMapper.writeValueAsBytes(ackData);
        String ackBase64 = Base64.getEncoder().encodeToString(ackBytes);

        SessionState state = new SessionState();
        state.setInitiator(false);
        state.setPartnerId(partnerId);
        state.setPartnerUrl(partner.getUrl());
        state.setPartnerPublicKey(partnerPubKey);
        state.setChosenAlgo(chosen);
        state.setHelloPayloadBytes(helloBytes);
        state.setAckPayloadBytes(ackBytes);

        // Kézfogás-hash (TH) kiszámítása
        byte[] th = Lab4Crypto.transcriptHash(
                sessionId,
                partnerId,                        // id_A (kezdeményező)
                registerService.getClientId(),    // id_B (fogadó)
                helloBytes,
                ackBytes
        );
        state.setTranscriptHash(th);
        sessions.put(sessionId, state);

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

    public void ack(MessageIn ack) throws Exception {
        String sessionId = ack.getSession_id();
        SessionState state = sessions.get(sessionId);
        if (state == null) {
            appendLog(sessionId, "HIBA: hianyzo session az ack-nal");
            return;
        }

        byte[] ackBytes = Base64.getDecoder().decode(ack.getPayload());
        state.setAckPayloadBytes(ackBytes); // nyers bájtok újrakódolás nélkül

        Map<String, Object> payload = objectMapper.readValue(
                new String(ackBytes, StandardCharsets.UTF_8),
                new TypeReference<>() {}
        );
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
            appendLog(sessionId, "hibas algoritmus valasztas az ack-ban, session megszakitva");
            sessions.remove(sessionId);
            return;
        }

        state.setChosenAlgo(chosen);
        appendLog(sessionId, "egyeztetett algoritmus elfogadva: " + chosen);

        // Kézfogás-hash (TH)
        byte[] th = Lab4Crypto.transcriptHash(
                sessionId,
                registerService.getClientId(), // id_A
                state.getPartnerId(),          // id_B
                state.getHelloPayloadBytes(),
                ackBytes
        );
        state.setTranscriptHash(th);

        // halfsecret (A -> B): {"enc": "<base64>", "sig": "<base64>"}
        byte[] mySecret = randomBytes(32);
        state.setMyHalfSecret(mySecret);
        appendLog(sessionId, "sajat feltitok generalva: " + HexFormat.of().formatHex(mySecret));

        byte[] encA = encryptRsaOaepBytes(state.getPartnerPublicKey(), mySecret);
        state.setEncABytes(encA);

        ByteArrayOutputStream sigInputA = new ByteArrayOutputStream();
        sigInputA.write(Lab4Crypto.lp("lab4-A"));
        sigInputA.write(th);
        sigInputA.write(Lab4Crypto.lp(encA));
        byte[] sigA = Lab4Crypto.signPss(registerService.getRsaKeyPair().getPrivate(), sigInputA.toByteArray());

        Map<String, String> hsPayload = Map.of(
                "enc", Base64.getEncoder().encodeToString(encA),
                "sig", Base64.getEncoder().encodeToString(sigA)
        );
        String hsBase64 = Base64.getEncoder().encodeToString(objectMapper.writeValueAsBytes(hsPayload));

        MessageIn hsEnvelope = new MessageIn("halfsecret", registerService.getClientId(), state.getPartnerId(), sessionId, hsBase64);
        appendLog(sessionId, "kuldes, " + hsEnvelope);

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(hsEnvelope)
                .retrieve()
                .toBodilessEntity();
    }

    public void halfsecret(MessageIn hs) throws Exception {
        String sessionId = hs.getSession_id();
        SessionState state = sessions.get(sessionId);
        if (state == null || state.getTranscriptHash() == null) {
            appendLog(sessionId, "HIBA: hianyzo session vagy TH a halfsecret-nel");
            return;
        }

        Map<String, Object> hsMap = decodeJson(hs.getPayload());
        byte[] encBytes = Base64.getDecoder().decode((String) hsMap.get("enc"));
        byte[] sigBytes = Base64.getDecoder().decode((String) hsMap.get("sig"));

        if (!state.isInitiator()) {
            // Fogadó (B) ellenőrzi sig_A-t: LP("lab4-A") || TH || LP(enc_A)
            ByteArrayOutputStream verifyIn = new ByteArrayOutputStream();
            verifyIn.write(Lab4Crypto.lp("lab4-A"));
            verifyIn.write(state.getTranscriptHash());
            verifyIn.write(Lab4Crypto.lp(encBytes));

            if (!Lab4Crypto.verifyPss(state.getPartnerPublicKey(), verifyIn.toByteArray(), sigBytes)) {
                appendLog(sessionId, "HIBA: ervenytelen RSA-PSS alairas (sig_A), session megszakitva");
                sessions.remove(sessionId);
                return;
            }
            state.setEncABytes(encBytes);

            byte[] partnerSecret = decryptRsaOaepBytes(registerService.getRsaKeyPair().getPrivate(), encBytes);
            state.setPartnerHalfSecret(partnerSecret);
            appendLog(sessionId, "partner feltitok visszafejtve es alairas OK: " + HexFormat.of().formatHex(partnerSecret));

            byte[] mySecret = randomBytes(32);
            state.setMyHalfSecret(mySecret);
            appendLog(sessionId, "sajat feltitok generalva: " + HexFormat.of().formatHex(mySecret));

            deriveSharedKeys(state, sessionId);

            // B -> A: sig_B = Sign_B(LP("lab4-B") || TH || LP(enc_A) || LP(enc_B))
            byte[] encB = encryptRsaOaepBytes(state.getPartnerPublicKey(), mySecret);
            ByteArrayOutputStream sigInputB = new ByteArrayOutputStream();
            sigInputB.write(Lab4Crypto.lp("lab4-B"));
            sigInputB.write(state.getTranscriptHash());
            sigInputB.write(Lab4Crypto.lp(state.getEncABytes()));
            sigInputB.write(Lab4Crypto.lp(encB));
            byte[] sigB = Lab4Crypto.signPss(registerService.getRsaKeyPair().getPrivate(), sigInputB.toByteArray());

            Map<String, String> hsPayloadB = Map.of(
                    "enc", Base64.getEncoder().encodeToString(encB),
                    "sig", Base64.getEncoder().encodeToString(sigB)
            );
            String hsBase64B = Base64.getEncoder().encodeToString(objectMapper.writeValueAsBytes(hsPayloadB));

            MessageIn hsEnvelope = new MessageIn("halfsecret", registerService.getClientId(), state.getPartnerId(), sessionId, hsBase64B);
            appendLog(sessionId, "kuldes, " + hsEnvelope);

            restClient.post()
                    .uri(state.getPartnerUrl() + "/inbox")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(hsEnvelope)
                    .retrieve()
                    .toBodilessEntity();
        } else {
            // Kezdeményező (A) ellenőrzi sig_B-t: LP("lab4-B") || TH || LP(enc_A) || LP(enc_B)
            ByteArrayOutputStream verifyIn = new ByteArrayOutputStream();
            verifyIn.write(Lab4Crypto.lp("lab4-B"));
            verifyIn.write(state.getTranscriptHash());
            verifyIn.write(Lab4Crypto.lp(state.getEncABytes()));
            verifyIn.write(Lab4Crypto.lp(encBytes));

            if (!Lab4Crypto.verifyPss(state.getPartnerPublicKey(), verifyIn.toByteArray(), sigBytes)) {
                appendLog(sessionId, "HIBA: ervenytelen RSA-PSS alairas (sig_B), session megszakitva");
                sessions.remove(sessionId);
                return;
            }

            byte[] partnerSecret = decryptRsaOaepBytes(registerService.getRsaKeyPair().getPrivate(), encBytes);
            state.setPartnerHalfSecret(partnerSecret);
            appendLog(sessionId, "partner feltitok visszafejtve es alairas OK: " + HexFormat.of().formatHex(partnerSecret));

            deriveSharedKeys(state, sessionId);

            sendEncryptedEnvelope(state, sessionId, "msg", buildFirstInitiatorMessage(state));
            state.setSentMessages(1);
        }
    }

    public void deriveSharedKeys(SessionState state, String sessionId) throws Exception {
        byte[] keyA = state.isInitiator() ? state.getMyHalfSecret() : state.getPartnerHalfSecret();
        byte[] keyB = state.isInitiator() ? state.getPartnerHalfSecret() : state.getMyHalfSecret();

        byte[] ikm = new byte[keyA.length + keyB.length];
        System.arraycopy(keyA, 0, ikm, 0, keyA.length);
        System.arraycopy(keyB, 0, ikm, keyA.length, keyB.length);

        byte[] salt = state.getTranscriptHash();
        int keyLength = getKeyLengthBytes(state.getChosenAlgo().getCipher());

        state.setKEncAB(Lab4Crypto.hkdfSha256(ikm, salt, "lab4 enc A->B", keyLength));
        state.setKMacAB(Lab4Crypto.hkdfSha256(ikm, salt, "lab4 mac A->B", 32));
        state.setKEncBA(Lab4Crypto.hkdfSha256(ikm, salt, "lab4 enc B->A", keyLength));
        state.setKMacBA(Lab4Crypto.hkdfSha256(ikm, salt, "lab4 mac B->A", 32));

        appendLog(sessionId, "HKDF-SHA256 kulcsok szarmaztatva (4 kulcs, L=" + keyLength + ")");
    }

    public void msg(MessageIn msg) throws Exception {
        String sessionId = msg.getSession_id();
        SessionState state = sessions.get(sessionId);
        if (state == null || state.getKEncAB() == null) {
            appendLog(sessionId, "figyelmeztetes: hianyzo session vagy kulcs az msg-nel");
            return;
        }

        String plaintext = decryptAndVerifyMsg(state, sessionId, "msg", msg.getPayload());
        if (plaintext == null) {
            return; // MAC vagy számláló hiba -> eldobva és naplózva
        }
        checkAndLogTransfer(sessionId, plaintext);

        if (!state.isInitiator()) {
            int replyNumber = state.getSentMessages() + 1;
            sendEncryptedEnvelope(state, sessionId, "msg", buildMessage(replyNumber));
            state.setSentMessages(replyNumber);
        } else {
            if (state.getSentMessages() < 2) {
                sendEncryptedEnvelope(state, sessionId, "msg", buildMessage(2));
                state.setSentMessages(2);
            } else {
                sendEncryptedEnvelope(state, sessionId, "bye", "BYE");
                sessions.remove(sessionId);
                appendLog(sessionId, "session sikeresen lezarva (titkositott bye elkuldve)");
            }
        }
    }

    public void bye(MessageIn bye) throws Exception {
        String sessionId = bye.getSession_id();
        SessionState state = sessions.get(sessionId);
        if (state == null || state.getKEncAB() == null) {
            appendLog(sessionId, "figyelmeztetes: hianyzo session vagy kulcs a bye-nal");
            return;
        }

        String plaintext = decryptAndVerifyMsg(state, sessionId, "bye", bye.getPayload());
        if (plaintext == null) {
            return; // Hamis bye eldobva!
        }

        sessions.remove(sessionId);
        appendLog(sessionId, "session lezarva (ervenyes bye fogadva: " + plaintext + ")");
    }

    public void sendEncryptedEnvelope(SessionState state, String sessionId, String type, String plaintext) throws Exception {
        byte[] encKey = state.isInitiator() ? state.getKEncAB() : state.getKEncBA();
        byte[] macKey = state.isInitiator() ? state.getKMacAB() : state.getKMacBA();
        long ctr = state.getSendCounter();
        state.setSendCounter(ctr + 1);

        Algorithm algo = state.getChosenAlgo();
        byte[] iv = "ECB".equalsIgnoreCase(algo.getMode()) ? new byte[0] : randomBytes(algo.getBlocksize());

        ReadConfig.Config config = new ReadConfig.Config();
        config.setCipher(algo.getCipher());
        config.setBlocksize(algo.getBlocksize());
        config.setMode(algo.getMode());
        config.setPadding(algo.getPadding());
        config.setKeyBase64(Base64.getEncoder().encodeToString(encKey));
        config.setIvBase64(Base64.getEncoder().encodeToString(iv));

        CipherEngine engine = new CipherEngine(config);
        byte[] ciphertext = engine.encrypt(plaintext.getBytes(StandardCharsets.UTF_8));

        byte[] tag = Lab4Crypto.msgTag(macKey, type, sessionId, ctr, iv, ciphertext);

        ByteBuffer out = ByteBuffer.allocate(8 + iv.length + ciphertext.length + tag.length);
        out.putLong(ctr);
        out.put(iv);
        out.put(ciphertext);
        out.put(tag);

        String base64Payload = Base64.getEncoder().encodeToString(out.array());
        MessageIn envelope = new MessageIn(type, registerService.getClientId(), state.getPartnerId(), sessionId, base64Payload);
        appendLog(sessionId, "kuldes (ctr=" + ctr + "), " + envelope);

        restClient.post()
                .uri(state.getPartnerUrl() + "/inbox")
                .contentType(MediaType.APPLICATION_JSON)
                .body(envelope)
                .retrieve()
                .toBodilessEntity();
    }

    private String decryptAndVerifyMsg(SessionState state, String sessionId, String type, String base64Payload) throws Exception {
        byte[] encKey = state.isInitiator() ? state.getKEncBA() : state.getKEncAB();
        byte[] macKey = state.isInitiator() ? state.getKMacBA() : state.getKMacAB();
        Algorithm algo = state.getChosenAlgo();
        int ivLen = "ECB".equalsIgnoreCase(algo.getMode()) ? 0 : algo.getBlocksize();

        byte[] combined = Base64.getDecoder().decode(base64Payload);
        if (combined.length < 8 + ivLen + 32) {
            appendLog(sessionId, "HIBA: tul rovid " + type + " payload");
            return null;
        }

        long receivedCtr = ByteBuffer.wrap(combined, 0, 8).getLong();
        byte[] iv = Arrays.copyOfRange(combined, 8, 8 + ivLen);
        byte[] ciphertext = Arrays.copyOfRange(combined, 8 + ivLen, combined.length - 32);
        byte[] receivedTag = Arrays.copyOfRange(combined, combined.length - 32, combined.length);

        // 1. Először MAC ellenőrzés (konstans idejű összehasonlítás)
        byte[] expectedTag = Lab4Crypto.msgTag(macKey, type, sessionId, receivedCtr, iv, ciphertext);
        if (!MessageDigest.isEqual(expectedTag, receivedTag)) {
            appendLog(sessionId, "MAC hiba (" + type + "), uzenet eldobva");
            return null;
        }

        // 2. Másodszor számláló ellenőrzés
        long expectedCtr = state.getRecvCounter();
        if (receivedCtr != expectedCtr) {
            appendLog(sessionId, "szamlalo hiba (" + type + "): vart=" + expectedCtr + ", kapott=" + receivedCtr);
            return null;
        }
        state.setRecvCounter(expectedCtr + 1);

        // 3. Csak ezután visszafejtés
        ReadConfig.Config config = new ReadConfig.Config();
        config.setCipher(algo.getCipher());
        config.setBlocksize(algo.getBlocksize());
        config.setMode(algo.getMode());
        config.setPadding(algo.getPadding());
        config.setKeyBase64(Base64.getEncoder().encodeToString(encKey));
        config.setIvBase64(Base64.getEncoder().encodeToString(iv));

        CipherEngine engine = new CipherEngine(config);
        byte[] plaintextBytes = engine.decrypt(ciphertext);
        String plaintext = new String(plaintextBytes, StandardCharsets.UTF_8);

        appendLog(sessionId, "visszafejtes OK (" + type + ", ctr=" + receivedCtr + "): [" + plaintext + "]");
        return plaintext;
    }

    public void checkAndLogTransfer(String sessionId, String plaintext) {
        if (plaintext != null && plaintext.startsWith("OSSZEG=")) {
            String osszeg = null, token = null, megjegyzes = null;
            for (String part : plaintext.split(";")) {
                if (part.startsWith("OSSZEG=")) osszeg = part.substring("OSSZEG=".length()).trim();
                else if (part.startsWith("TOKEN=")) token = part.substring("TOKEN=".length()).trim();
                else if (part.startsWith("MEGJEGYZES=")) megjegyzes = part.substring("MEGJEGYZES=".length()).trim();
            }
            if (osszeg != null && token != null) {
                appendLog(sessionId, "UTALAS osszeg=" + osszeg + " token=" + token + " megjegyzes=" + megjegyzes);
                return;
            }
        }
        appendLog(sessionId, "dekodolt uzenet: " + plaintext);
    }

    private String buildFirstInitiatorMessage(SessionState state) {
        Map<String, String> transfer = state.getTransfer();
        if (transfer != null && transfer.get("amount") != null && transfer.get("token") != null) {
            String amountPadded = String.format("%09d", Long.parseLong(transfer.get("amount").trim()));
            return String.format(
                    "OSSZEG=%s;TOKEN=%s;MEGJEGYZES=Utalas a 4. laborban",
                    amountPadded,
                    transfer.get("token").trim()
            );
        }
        return buildMessage(1);
    }

    public String getLog() {
        return logok.toString();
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
        return objectMapper.readValue(new String(decodedBytes, StandardCharsets.UTF_8), new TypeReference<>() {});
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private byte[] encryptRsaOaepBytes(PublicKey publicKey, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return cipher.doFinal(data);
    }

    private byte[] decryptRsaOaepBytes(PrivateKey privateKey, byte[] cipherBytes) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey, new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return cipher.doFinal(cipherBytes);
    }

    private String buildMessage(int index) {
        String base = "Ez a(z) " + index + ". titkositott uzenet a kliensitol (" + registerService.getClientId() + "). ";
        while (base.length() < 260) {
            base += "jhblhjhn vjh vg ";
        }
        return base;
    }
}
