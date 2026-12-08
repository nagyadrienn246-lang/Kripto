package org.example.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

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
    Map<String, String> pubkey1;
    Map<String, String> pubkey2;
    Algorithm chosen;
    private byte[] halfsecret1;
    private byte[] halfsecret2;
    private byte[] sharedKeyBytes;
}
