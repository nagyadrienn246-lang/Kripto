package org.example.service;

import jakarta.annotation.PostConstruct;
import lombok.AllArgsConstructor;
import lombok.Getter;
import org.example.model.Partner;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

@Service
@AllArgsConstructor
public class RegisterService {
    private final RestClient restClient;

    @Value("${client.id}")
    @Getter
    private String clientId;

    @Value("${public.url}")
    private String publicUrl;

    @Value("${keyserver.url}")
    private String initialKeyServerUrl;

    @Getter
    private volatile String currentKeyServerUrl;

    @Getter
    private volatile KeyPair rsaKeyPair;

    @PostConstruct
    public void init() throws Exception {
        modifyAfterConfigure(initialKeyServerUrl);
    }

    public synchronized void modifyAfterConfigure(String newKeyServerUrl) throws Exception {

        currentKeyServerUrl = newKeyServerUrl;

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        this.rsaKeyPair = kpg.generateKeyPair();

        RSAPublicKey publicKey = (RSAPublicKey) this.rsaKeyPair.getPublic();

        String nBase64 = Base64.getEncoder().encodeToString(toUnsignedBytes(publicKey.getModulus()));
        String eBase64 = Base64.getEncoder().encodeToString(toUnsignedBytes(publicKey.getPublicExponent())); // "AQAB"

        Partner regist = new Partner(clientId, publicUrl, Map.of("n", nBase64, "e", eBase64));

        restClient.post()
                .uri(currentKeyServerUrl + "/register")
                .contentType(MediaType.APPLICATION_JSON)
                .body(regist)
                .retrieve()
                .toBodilessEntity();

    }

    private byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            return Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return bytes;
    }
}
