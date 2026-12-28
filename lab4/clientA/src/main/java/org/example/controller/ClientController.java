package org.example.controller;

import jakarta.validation.Valid;
import lombok.AllArgsConstructor;
import lombok.RequiredArgsConstructor;
import org.example.dto.ConfigureRequest;
import org.example.dto.MessageIn;
import org.example.dto.StartRequest;
import org.example.service.AlgorithmService;
import org.example.service.ClientService;
import org.example.service.RegisterService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequiredArgsConstructor
public class ClientController {
    private final ClientService clientService;
    private final AlgorithmService algorithmService;
    private final RegisterService registerService;
    @Value("${control.token}")
    private String controlToken;

    @PostMapping("/inbox")
    private ResponseEntity<?> communication(@Valid @RequestBody MessageIn messageIn) throws Exception {
        clientService.processEnvelope(messageIn);

        return ResponseEntity
                .status(HttpStatus.ACCEPTED)
                .body(Map.of("status", "accepted"));
    }

    @PostMapping("/control/configure")
    public ResponseEntity configure(@RequestHeader(value = "X-Control-Token", required = false) String authHeader, @Valid @RequestBody ConfigureRequest configureRequest) throws Exception {
        String token = authHeader.startsWith("Bearer ") ? authHeader.substring(7) : authHeader;
        if (!controlToken.equals(token.trim())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Unauthorized"));
        }

        if(configureRequest.getAlgorithms()!=null && !configureRequest.getAlgorithms().isEmpty()){
            algorithmService.updateAlgorithms(configureRequest.getAlgorithms());
        }

        if(configureRequest.getKeyserver()!=null && !configureRequest.getKeyserver().isBlank()){
            registerService.modifyAfterConfigure(configureRequest.getKeyserver());
        }
        return ResponseEntity.status(HttpStatus.OK).body(Map.of("status", "created"));
    }

    @PostMapping("/control/start")
    public ResponseEntity start(@RequestHeader(value = "X-Control-Token", required = false) String authHeader,@Valid @RequestBody StartRequest startRequest) throws Exception {
        String token = authHeader.startsWith("Bearer ") ? authHeader.substring(7) : authHeader;
        if (!controlToken.equals(token.trim())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Unauthorized"));
        }

        String sessionId = clientService.startSession(startRequest.getPeer(), startRequest.getTransfer());
        return ResponseEntity.ok(Map.of("status", "started", "session_id", sessionId));
    }

    @GetMapping("/log")
    private ResponseEntity<?> getlog(@RequestHeader(value = "X-Control-Token", required = false) String authHeader){
        String token = authHeader.startsWith("Bearer ") ? authHeader.substring(7) : authHeader;
        if (!controlToken.equals(token.trim())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Unauthorized"));
        }
        return ResponseEntity.ok(registerService.getLog() + clientService.getLog());
    }


}
