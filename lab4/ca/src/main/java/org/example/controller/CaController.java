package org.example.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.example.dto.CodesRequest;
import org.example.dto.IssueRequest;
import org.example.dto.RevokeRequest;
import org.example.service.CaService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;

@RequiredArgsConstructor
@RestController
public class CaController {
    private final CaService caService;

    @Value("${control.token}")
    private String controlToken;

    private void checkToken(String token) {
        if (token == null || !token.equals(controlToken)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid X-Control-Token");
        }
    }

    @GetMapping(value = "/ca.pem", produces = "application/x-pem-file")
    public ResponseEntity<String> getCaPem() {
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/x-pem-file"))
                .body(caService.getCaCertificatePem());
    }

    @PostMapping("/issue")
    public Map<String, String> issue(@Valid @RequestBody IssueRequest request) {
        String certPem = caService.issueCertificate(
                request.getClient_id(),
                request.getCsr(),
                request.getRegistration_code()
        );
        return Map.of("cert", certPem);
    }

    @GetMapping(value = "/crl", produces = "application/x-pem-file")
    public ResponseEntity<String> getCrl() {
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/x-pem-file"))
                .body(caService.generateCrlPem());
    }

    @PostMapping("/control/codes")
    public ResponseEntity<Void> setCodes(
            @RequestHeader(value = "X-Control-Token", required = false) String token,
            @Valid @RequestBody CodesRequest request) {
        checkToken(token);
        caService.setCodes(request.getCodes());
        return ResponseEntity.ok().build();
    }

    @PostMapping("/control/revoke")
    public Map<String, List<BigInteger>> revoke(
            @RequestHeader(value = "X-Control-Token", required = false) String token,
            @Valid @RequestBody RevokeRequest request) {
        checkToken(token);
        List<BigInteger> revoked = caService.revokeClient(request.getClient_id());
        return Map.of("revoked", revoked);
    }

    @GetMapping(value = "/log", produces = MediaType.TEXT_PLAIN_VALUE)
    public String getLog(@RequestHeader(value = "X-Control-Token", required = false) String token) {
        checkToken(token);
        return caService.getLogs();
    }
}
