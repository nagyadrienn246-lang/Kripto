package org.example.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.example.dto.RegisterRequest;
import org.example.model.Registration;
import org.example.service.KeyService;
import org.osgi.annotation.bundle.Header;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Optional;

@RestController
@RequiredArgsConstructor
public class keyServiceController {
    private final KeyService keyService;
    @Value("${control.token}")
    private String controlToken;

    @PostMapping("/register")
    public ResponseEntity register(@Valid @RequestBody RegisterRequest request){
        keyService.save(request);
        return ResponseEntity.ok(Map.of("status", "ok"));
    }

    @GetMapping("/lookup/{client_id}")
    private ResponseEntity<?> lookup(@PathVariable String client_id){
        Optional<Registration> client = keyService.findById(client_id);
        if (client.isPresent()){
            return ResponseEntity.status(HttpStatus.OK).body(client.get());
        }
        else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error","not found"));
        }
    }

    @GetMapping("/log")
    private ResponseEntity<?> getlog(@RequestHeader(value = "X-Control-Token", required = false) String authHeader){
        String token = authHeader.startsWith("Bearer ") ? authHeader.substring(7) : authHeader;
        if (!controlToken.equals(token.trim())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Unauthorized"));
        }
        return ResponseEntity.ok(keyService.getLog());
    }
}
