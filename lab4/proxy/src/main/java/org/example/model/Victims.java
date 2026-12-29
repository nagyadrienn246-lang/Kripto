package org.example.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.example.dto.MessageIn;

import java.util.Map;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class Victims {
    String name1;
    String name2;
    String initiator;
    Boolean bitflip;
    Integer msgSent;
    String original_amount;
    String target_amount;
    String url1;
    String url2;
    String cert1;
    String cert2;
    Algorithm chosen;
    private byte[] halfsecret1;
    private byte[] halfsecret2;
    private byte[] sharedKeyBytes;
    String mode;
    private MessageIn savedMsg;
    boolean replayed;
    private byte[] transcriptHash;
    private String helloPayload;
    private String ackPayload;
    private byte[] encABytes;
    private byte[] kEncAB;
    private byte[] kMacAB;
    private byte[] kEncBA;
    private byte[] kMacBA;
    private long sendCounter = 0;
    private long recvCounter = 0;


}
