package org.example;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
@Tag("integration")
class Lab4IntegrationTest {


    private static final String CA_URL = System.getProperty("ca.url", "http://localhost:8084");
    private static final String KS_URL = System.getProperty("ks.url", "http://localhost:8082");
    private static final String C1_URL = System.getProperty("c1.url", "http://localhost:8080");
    private static final String C2_URL = System.getProperty("c2.url", "http://localhost:8081");

    private static final String C1_ID = System.getProperty("c1.id", "naim2486-1");
    private static final String C2_ID = System.getProperty("c2.id", "naim2486-2");
    private static final String CONTROL_TOKEN = System.getProperty("control.token", "vigenere");

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();
    private final ObjectMapper mapper = new ObjectMapper();


    @Test
    void fullConversationThenFailAfterRevoke() throws Exception {
        String code1 = "it-code-" + System.nanoTime() + "-1";
        String code2 = "it-code-" + System.nanoTime() + "-2";


        HttpResponse<String> codesResp = postJson(
                CA_URL + "/control/codes",
                Map.of("codes", Map.of(C1_ID, code1, C2_ID, code2)),
                true
        );
        assertEquals(200, codesResp.statusCode(), "CA /control/codes hiba: " + codesResp.body());


        HttpResponse<String> caPemResp = get(CA_URL + "/ca.pem", false);
        assertEquals(200, caPemResp.statusCode(), "CA /ca.pem hiba");
        String caFingerprint = sha256DerHex(caPemResp.body());


        var algos = List.of(
                Map.<String, Object>of("cipher", "AES-256", "blocksize", 16, "mode", "CBC", "padding", "SF"),
                Map.<String, Object>of("cipher", "AES-128", "blocksize", 16, "mode", "CBC", "padding", "SF")
        );


        HttpResponse<String> cfg1 = postJson(C1_URL + "/control/configure", Map.of(
                "keyserver", KS_URL,
                "ca_url", CA_URL,
                "ca_fingerprint", caFingerprint,
                "registration_code", code1,
                "algorithms", algos
        ), true);
        assertEquals(200, cfg1.statusCode(), "Kliens 1 configure hiba: " + cfg1.body());

        HttpResponse<String> cfg2 = postJson(C2_URL + "/control/configure", Map.of(
                "keyserver", KS_URL,
                "ca_url", CA_URL,
                "ca_fingerprint", caFingerprint,
                "registration_code", code2,
                "algorithms", algos
        ), true);
        assertEquals(200, cfg2.statusCode(), "Kliens 2 configure hiba: " + cfg2.body());


        HttpResponse<String> start1 = postJson(C2_URL + "/control/start", Map.of(
                "peer", C1_ID
        ), true);
        assertTrue(start1.statusCode() == 200 || start1.statusCode() == 202,
                "Elso session inditas hiba: " + start1.statusCode() + " " + start1.body());


        Thread.sleep(1500);

        String c1LogBefore = get(C1_URL + "/log", true).body();
        String c2LogBefore = get(C2_URL + "/log", true).body();
        assertFalse(c2LogBefore.contains("revoked"),
                "Revoke elott nem szabadna revoked hibat kapni!\n" + c2LogBefore);
        assertTrue(c1LogBefore.contains("bye") || c2LogBefore.contains("bye"),
                "A beszelgetesnek el kellett volna jutnia a bye uzenetig!\nC1:\n" + c1LogBefore + "\nC2:\n" + c2LogBefore);


        HttpResponse<String> revokeResp = postJson(
                CA_URL + "/control/revoke",
                Map.of("client_id", C1_ID),
                true
        );
        assertEquals(200, revokeResp.statusCode(), "CA /control/revoke hiba: " + revokeResp.body());
        assertTrue(revokeResp.body().contains("revoked"), "A valasznak tartalmaznia kell a revoked mezot");


        HttpResponse<String> start2 = postJson(C2_URL + "/control/start", Map.of(
                "peer", C1_ID
        ), true);
        Thread.sleep(800);

        String c2LogAfter = get(C2_URL + "/log", true).body();
        boolean rejected = start2.statusCode() >= 400
                || c2LogAfter.toLowerCase().contains("revoked");
        assertTrue(rejected,
                "Revoke utan a kliens nem tudhat kommunikalni (varhato: revoked vagy 4xx/5xx)!\n"
                        + "status=" + start2.statusCode() + ", body=" + start2.body() + "\nLog:\n" + c2LogAfter);
    }



    private HttpResponse<String> get(String url, boolean withToken) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
        if (withToken) {
            b.header("X-Control-Token", CONTROL_TOKEN);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private HttpResponse<String> postJson(String url, Object body, boolean withToken) throws Exception {
        String json = mapper.writeValueAsString(body);
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        if (withToken) {
            b.header("X-Control-Token", CONTROL_TOKEN);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private String sha256DerHex(String certPem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(certPem.getBytes(StandardCharsets.UTF_8))
        );
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        return HexFormat.of().formatHex(digest);
    }
}
