package org.example.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;

import java.util.List;

@Data
@AllArgsConstructor
public class ConfigureRequest {
    @NotBlank
    private String keyserver;
    private String ca_url;
    private String ca_fingerprint;
    private String registration_code;
    private List<Algorithm> algorithms;
}
