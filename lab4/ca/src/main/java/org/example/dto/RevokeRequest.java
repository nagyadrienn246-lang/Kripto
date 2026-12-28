package org.example.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class RevokeRequest {
    @NotBlank
    private String client_id;
}
