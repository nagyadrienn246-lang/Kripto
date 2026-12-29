package org.example.model;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class ProxyModell {
    @JsonProperty("keyserver")
    String keyServer;
    List<String> victims;
    String mode;
    String original_amount;
    String target_amount;
    String impersonate;
    String private_key;
    String cert;
}
