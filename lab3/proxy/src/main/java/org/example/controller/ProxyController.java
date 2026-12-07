package org.example.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.example.dto.MessageIn;
import org.example.model.ProxyModell;
import org.example.service.ProxyService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RequiredArgsConstructor
@RestController
public class ProxyController {
    private final ProxyService proxyService;
    @Value("${control.token}")
    private String controlToken;

    @PostMapping("/control/attack")
    private ResponseEntity<?> attack(@RequestHeader(value = "X-Control-Token", required = false)  String authHeader,@RequestBody ProxyModell modell) throws Exception {
        String token = authHeader.startsWith("Bearer ") ? authHeader.substring(7) : authHeader;
        if (!controlToken.equals(token.trim())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Unauthorized"));
        }
        proxyService.attack(modell);
        return ResponseEntity.ok().body(Map.of("attack","created"));
    }

    @PostMapping("/inbox")
    private ResponseEntity<?> inbox(@Valid @RequestBody MessageIn messageIn) throws Exception {
        proxyService.processEnvelope(messageIn);

        return ResponseEntity
                .status(HttpStatus.ACCEPTED)
                .body(Map.of("status", "accepted"));
    }

    @GetMapping("/log")
    public ResponseEntity<?> getLog(@RequestHeader(value = "X-Control-Token", required = false)  String authHeader){
        String token = authHeader.startsWith("Bearer ") ? authHeader.substring(7) : authHeader;
        if (!controlToken.equals(token.trim())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Unauthorized"));
        }
        return ResponseEntity.ok(proxyService.getLog());
    }
}
