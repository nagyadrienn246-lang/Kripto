package org.example.service;

import lombok.extern.slf4j.Slf4j;
import org.example.dto.RegisterRequest;
import org.example.model.Registration;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Slf4j
@Service
public class KeyService {
    private final Map<String, Registration> storage = new ConcurrentHashMap<>();
    private final StringBuffer logok = new StringBuffer();

    private void appendLog(String event) {
        String line = LocalDateTime.now() + ", KeyServer, session_id: -, " + event;
        log.info(line);
        logok.append(line).append("\n");
    }

    private String formatPubkeyHex(Map<String, String> pubkey) {
        if (pubkey == null) {
            return "null";
        }
        String nHex = pubkey.get("n") != null
                ? HexFormat.of().formatHex(Base64.getDecoder().decode(pubkey.get("n")))
                : "null";
        String eHex = pubkey.get("e") != null
                ? HexFormat.of().formatHex(Base64.getDecoder().decode(pubkey.get("e")))
                : "null";
        return  " n =" + nHex + ", e =" + eHex + "}";
    }

    public Registration save(RegisterRequest request) {
        appendLog("regisztracio (POST /register), client_id: " + request.getClient_id()
                + ", url: " + request.getUrl()
                + ", pubkey: " + formatPubkeyHex(request.getPubkey()));

        Registration client = new Registration(
                request.getClient_id(),
                request.getUrl(),
                request.getPubkey()
        );

        storage.put(client.getClient_id(), client);
        return client;
    }

    public String getLog() {
        return logok.toString();
    }

    public Optional<Registration> findById(String clientId) {
        Optional<Registration> found = Optional.ofNullable(storage.get(clientId));
        if (found.isPresent()) {
            Registration reg = found.get();
            appendLog("lekerdezes (GET /lookup/" + clientId + "), talalat -> url: " + reg.getUrl()
                    + ", pubkey: " + formatPubkeyHex(reg.getPubkey()));
        } else {
            appendLog("lekerdezes (GET /lookup/" + clientId + "), nincs talalat (404)");
        }
        return found;
    }
}