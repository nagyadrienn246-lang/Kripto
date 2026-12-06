package org.example.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;

import java.util.Map;

@Data
@AllArgsConstructor
public class StartRequest {
    @NotBlank
    private String peer;

    private Map<String, String> transfer;
}
