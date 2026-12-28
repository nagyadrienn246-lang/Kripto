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
    private String cert;
}
