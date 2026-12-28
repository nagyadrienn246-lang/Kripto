import org.example.ServerMain;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;


@SpringBootTest(classes = ServerMain.class)
@AutoConfigureMockMvc
public class KeyServerTest {
    @Autowired
    private MockMvc mockMvc;

    @Test
    void testRegisterLookupOverwriteAndErrors() throws Exception {
        String validJson1 = """
                {
                  "client_id": "xyam0321-1",
                  "url": "http://localhost:8081",
                  "pubkey": { "n": "rixcXLJctjyiYeHx+cBIPxmo8aAhb/m0aMl9b2QeMMGKPe3uVyAjf09EVMGsM2iPrSXNrMxwUPHY19vYxDah65W0oxOpONSow6ceVi6169QSqEKXfNCsPRoUCts3C/W9GiYBuxsz/j8Y8UVjZHD0Zb5Rvwy1MiuKV4OiKR/zJ89u8G4L7r+Lrjz1Hdo4mhopYRH7lpomwUk1aMusqGt8JzXItTdWnP73KpUlqYTd+OxdXshpWZQIvMAvBtuUB8qeZg9RrkcVeZ40dkJ8C+WkQ5Yb6TQpSi4BkP0ImCtg9OSpm3wN/1uWHgZT46B7IGKuW45CmVRu2CU3lc2S6BQQiw==", "e": "AQAB" }
                }
                """;

        mockMvc.perform(post("/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validJson1))
                .andExpect(status().isOk());

        mockMvc.perform(get("/lookup/xyam0321-1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.client_id").value("xyam0321-1"))
                .andExpect(jsonPath("$.url").value("http://localhost:8081"))
                .andExpect(jsonPath("$.pubkey.n").value("rixcXLJctjyiYeHx+cBIPxmo8aAhb/m0aMl9b2QeMMGKPe3uVyAjf09EVMGsM2iPrSXNrMxwUPHY19vYxDah65W0oxOpONSow6ceVi6169QSqEKXfNCsPRoUCts3C/W9GiYBuxsz/j8Y8UVjZHD0Zb5Rvwy1MiuKV4OiKR/zJ89u8G4L7r+Lrjz1Hdo4mhopYRH7lpomwUk1aMusqGt8JzXItTdWnP73KpUlqYTd+OxdXshpWZQIvMAvBtuUB8qeZg9RrkcVeZ40dkJ8C+WkQ5Yb6TQpSi4BkP0ImCtg9OSpm3wN/1uWHgZT46B7IGKuW45CmVRu2CU3lc2S6BQQiw=="));


        String validJsonOverwrite = """
                {
                  "client_id": "xyam0321-1",
                  "url": "http://localhost:9091",
                  "pubkey": {  "n": "rBh0JSOa51JjgJXjy/K1EElJI0W2tmQLwHPINdQlc6DKplYJ584NXv+5MgcCkgk3zkxmiOfispuZDxrdtna/4SQvqbS+/VYCsJe0VXN6y9TI8X0jj0S6IbnMdyXxAisBLfJJ/Ch7sYb1e5mtn2N4MQTaCt25s2FGKD3a0AcsjEBhLAmPXNWMxE270TLKiBS8X3IRf0LhjgemFq3VtjIAwsa572pnF7LWPvCDUj2F+LdlVxZ6PlSyJTa9+oIfqV/8AFM7CKfyAfd1VNVS8NTv/LOWDOPbHiMwMDAnFHfrY8eCVbRSZK5WU7P8iBDIXqm7tZpdmoRoo9Fsji+RImC+Ew==", "e": "AQAB" }
                }
                """;

        mockMvc.perform(post("/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validJsonOverwrite))
                .andExpect(status().isOk());

        mockMvc.perform(get("/lookup/xyam0321-1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.url").value("http://localhost:9091"))
                .andExpect(jsonPath("$.pubkey.n").value("rBh0JSOa51JjgJXjy/K1EElJI0W2tmQLwHPINdQlc6DKplYJ584NXv+5MgcCkgk3zkxmiOfispuZDxrdtna/4SQvqbS+/VYCsJe0VXN6y9TI8X0jj0S6IbnMdyXxAisBLfJJ/Ch7sYb1e5mtn2N4MQTaCt25s2FGKD3a0AcsjEBhLAmPXNWMxE270TLKiBS8X3IRf0LhjgemFq3VtjIAwsa572pnF7LWPvCDUj2F+LdlVxZ6PlSyJTa9+oIfqV/8AFM7CKfyAfd1VNVS8NTv/LOWDOPbHiMwMDAnFHfrY8eCVbRSZK5WU7P8iBDIXqm7tZpdmoRoo9Fsji+RImC+Ew=="));


        mockMvc.perform(get("/lookup/xyam0321-99"))
                .andExpect(status().isNotFound());


        String invalidJson = """
                {
                  "client_id": "rossz-id",
                  "url": "",
                  "pubkey": {}
                }
                """;

        mockMvc.perform(post("/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidJson))
                .andExpect(status().isBadRequest());
    }
}
