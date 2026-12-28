package org.example.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.example.dto.Algorithm;

import javax.crypto.SecretKey;
import java.security.PublicKey;
import java.util.Map;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class SessionState {
    private boolean initiator;
    private String partnerId;
    private String partnerUrl;
    private PublicKey partnerPublicKey;

    private Algorithm chosenAlgo;

    private byte[] myHalfSecret;
    private byte[] partnerHalfSecret;
    private byte[] sharedKeyBytes;

    private int sentMessages;

    private Map<String,String> transfer;

    private byte[] helloPayloadBytes;
    private byte[] ackPayloadBytes;
    private byte[] transcriptHash;
    private byte[] encABytes;
    private byte[] kEncAB;
    private byte[] kMacAB;
    private byte[] kEncBA;
    private byte[] kMacBA;

    private long sendCounter = 0;
    private long recvCounter = 0;
}
