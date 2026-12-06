package org.example.service;

import lombok.extern.slf4j.Slf4j;
import org.example.dto.RegisterRequest;
import org.example.model.Registration;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Slf4j
@Service
public class KeyService {
    private final Map<String, Registration> storage = new ConcurrentHashMap<>();
    private String logok ="";

    public Registration save(RegisterRequest request) {
        String s = LocalDateTime.now() + ", KeyService, registration, " + request.toString();
        log.info(s);
        logok += s + "\n";
        Registration client = new Registration(
                request.getClient_id(),
                request.getUrl(),
                request.getPubkey()
        );

        storage.put(client.getClient_id(), client);
        return client;
    }

    public String getLog(){
        return logok;
    }

    public Optional<Registration> findById(String clientId) {
        String s = LocalDateTime.now() + ", KeyService, lookup, " + clientId;
        log.info(s);
        logok += s + "\n";
        return Optional.ofNullable(storage.get(clientId));
    }

}
