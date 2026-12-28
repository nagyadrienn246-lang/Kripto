package org.example.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;

import java.time.Instant;
import java.time.LocalDateTime;

@Data
@AllArgsConstructor
public class Verify {
    @NotBlank
    String cert;
    @NotBlank
    String root;
    String crl;
    @NotBlank
    String expected_id;
    Instant at;
}
