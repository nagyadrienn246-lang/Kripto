package org.example.dto;

import jakarta.validation.constraints.*;
import lombok.Data;

import java.util.Base64;
import java.util.Map;

@Data
public class RegisterRequest {
    @Pattern(regexp = "^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$")
    @NotBlank
    private String client_id;

    @NotBlank
    private String url;

    @NotNull
    private Map<String, String> pubkey;

    @AssertTrue(message = "Invalid pubkey")
    public boolean isPubkeyValid() {
        if (pubkey == null) {
            return true;
        }

        if (pubkey.size() != 2 || !"AQAB".equals(pubkey.get("e"))) {
            return false;
        }

        String nBase64 = pubkey.get("n");
        if (nBase64 == null || nBase64.isBlank()) {
            return false;
        }

        try {

            byte[] nBytes = Base64.getDecoder().decode(nBase64);


            return nBytes.length > 0 && nBytes[0] != 0;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
