package org.example.dto;

import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.util.Map;

@Data
public class CodesRequest {
    @NotNull
    private Map<String, String> codes;
}
