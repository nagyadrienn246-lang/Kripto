package org.example.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class IssueRequest {
    @NotBlank
    private String client_id;

    @NotBlank
    private String csr;

    @NotBlank
    private String registration_code;
}
