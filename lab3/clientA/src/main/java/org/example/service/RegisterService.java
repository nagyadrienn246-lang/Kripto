package org.example.service;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.example.model.Partner;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

@Slf4j
@Service
@RequiredArgsConstructor
public class RegisterService {
    private final RestClient restClient;
    private final StringBuffer logok = new StringBuffer();

    @Value("${client.id}")
    @Getter
    private String clientId;

    @Value("${public.url}")
    private String publicUrl;

    @Value("${keyserver.url:}")
    private String initialKeyServerUrl;

    @Getter
    private volatile String currentKeyServerUrl;

    @Getter
    private volatile KeyPair rsaKeyPair;

    private void appendLog(String event) {
        String line = LocalDateTime.now() + ", Kliens: " + clientId + ", session_id: -, " + event;
        log.info(line);
        logok.append(line).append("\n");
    }

    public String getLog() {
        return logok.toString();
    }

    @PostConstruct
    public void init() {
        if(initialKeyServerUrl== null || initialKeyServerUrl.isBlank()){
            appendLog("indulaskori regisztracio kihagyva (nincs keyserver.url megadva)");
            return;
        }else {
            try {
                modifyAfterConfigure(initialKeyServerUrl);
            } catch (Exception e) {
                appendLog("indulaskori regisztracio sikertelen (" + initialKeyServerUrl + "): " + e.getMessage());
            }
        }
    }

    public synchronized void modifyAfterConfigure(String newKeyServerUrl) throws Exception {

        currentKeyServerUrl = newKeyServerUrl;

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        this.rsaKeyPair = kpg.generateKeyPair();

        RSAPublicKey publicKey = (RSAPublicKey) this.rsaKeyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) this.rsaKeyPair.getPrivate();

        byte[] nBytes = toUnsignedBytes(publicKey.getModulus());
        byte[] eBytes = toUnsignedBytes(publicKey.getPublicExponent());
        byte[] dBytes = toUnsignedBytes(privateKey.getPrivateExponent());

        appendLog("RSA-2048 kulcspar generalva -> n=" + HexFormat.of().formatHex(nBytes)
                + ", e=" + HexFormat.of().formatHex(eBytes)
                + ", d=" + HexFormat.of().formatHex(dBytes));

        String nBase64 = Base64.getEncoder().encodeToString(nBytes);
        String eBase64 = Base64.getEncoder().encodeToString(eBytes); // "AQAB"

        Partner regist = new Partner(clientId, publicUrl, Map.of( "n", nBase64, "e", eBase64));

        appendLog("regisztracio kuldese (POST " + currentKeyServerUrl + "/register), url: " + publicUrl);

        restClient.post()
                .uri(currentKeyServerUrl + "/register")
                .contentType(MediaType.APPLICATION_JSON)
                .body(regist)
                .retrieve()
                .toBodilessEntity();

        appendLog("regisztracio sikeres (" + currentKeyServerUrl + "/register)");
    }

    private byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            return Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return bytes;
    }
}