package org.example;

import org.example.controller.ClientController;
import org.example.controller.keyServiceController;
import org.example.service.AlgorithmService;
import org.example.service.ClientService;
import org.example.service.KeyService;
import org.example.service.RegisterService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.web.client.RestClient;

import java.lang.reflect.MalformedParameterizedTypeException;
import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class IntegrationTest {
    @SpringBootApplication(scanBasePackages = "none")
    @Import({keyServiceController.class, KeyService.class})
    static class IsolatedKeyServerApp {}

    @SpringBootApplication(scanBasePackages = "none")
    @EnableAsync
    @Import({ClientController.class, ClientService.class, AlgorithmService.class, RegisterService.class})
    static class IsolatedClientApp {
        @org.springframework.context.annotation.Bean
        public RestClient restClient() {
            return RestClient.create();
        }
    }


    @Test
    void testEndToEndConversationBetweenTwoClientsAndKeyServer() throws Exception {
        String controlToken = "test-control-token";

        // KeyServer elindítása
        ConfigurableApplicationContext keyServerCtx = SpringApplication.run(
                IsolatedKeyServerApp.class,
                "--server.port=18080"
        );

        // Fogadó kliens
        ConfigurableApplicationContext client1Ctx = SpringApplication.run(
                IsolatedClientApp.class,
                "--server.port=18081",
                "--client.id=xyam0321-1",
                "--public.url=http://localhost:18081",
                "--keyserver.url=http://localhost:18080",
                "--control.token=" + controlToken,
                "--algorithms.file=src/main/resources/algorithms.json"
        );

        //  Kezdeményező kliens
        ConfigurableApplicationContext client2Ctx = SpringApplication.run(
                IsolatedClientApp.class,
                "--server.port=18082",
                "--client.id=xyam0321-2",
                "--public.url=http://localhost:18082",
                "--keyserver.url=http://localhost:18080",
                "--control.token=" + controlToken,
                "--algorithms.file=src/main/resources/algorithms.json"
        );

        try {
            RestClient rest = RestClient.create();


            rest.post()
                    .uri("http://localhost:18082/control/start")
                    .header("X-Control-Token", controlToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of(
                            "peer", "xyam0321-1",
                            "transfer", Map.of(
                                    "amount", "000000100",
                                    "token", "3f9a1c0b7d2e4a65"
                            )
                    ))
                    .retrieve()
                    .toBodilessEntity();

            // Megvárjuk az aszinkron üzenetváltást
            long deadline = System.currentTimeMillis() + Duration.ofSeconds(10).toMillis();
            String client1Log = "";
            String client2Log = "";
            while (System.currentTimeMillis() < deadline) {
                client1Log = rest.get().uri("http://localhost:18081/log").header("X-Control-Token", controlToken).retrieve().body(String.class);
                client2Log = rest.get().uri("http://localhost:18082/log").header("X-Control-Token", controlToken).retrieve().body(String.class);
                if (client1Log != null && client1Log.contains("bye fogadva")
                        && client2Log != null && client2Log.contains("bye elkuldve")) {
                    break;
                }
                Thread.sleep(100);
            }

            assertTrue(client1Log.contains("UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65"));
            assertTrue(client1Log.contains("bye fogadva"));
            assertTrue(client2Log.contains("bye elkuldve"));
        } finally {
            client2Ctx.close();
            client1Ctx.close();
            keyServerCtx.close();
        }
    }
}
