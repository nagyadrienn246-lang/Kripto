package org.example.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.example.dto.Algorithm;

import javax.crypto.SecretKey;
import java.util.Map;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class SessionState {
    private boolean initiator;
    private String partnerId;
    private String partnerUrl;
    private Map<String,String> partnerPublicKey;

    private Algorithm chosenAlgo;

    private byte[] myHalfSecret;
    private byte[] partnerHalfSecret;
    private byte[] sharedKeyBytes;

    private int sentMessages;

    private Map<String,String> transfer;
}
