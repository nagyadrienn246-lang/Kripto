package org.example.model;


import lombok.AllArgsConstructor;
import lombok.Data;

import java.util.Map;

@Data
@AllArgsConstructor
public class Partner {
    private String client_id;

    private String url;

    private Map<String, String> pubkey;
}

