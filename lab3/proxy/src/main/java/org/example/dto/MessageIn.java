package org.example.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class MessageIn {
    @NotBlank
    private String type;

    @Pattern(regexp = "^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$")
    @NotBlank
    private String from;

    @Pattern(regexp = "^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$")
    @NotBlank
    private String to;

    @NotBlank
    private String session_id;

    @NotNull
    private String payload;

    @AssertTrue(message = "Invalid type")
    public boolean isTypeValid() {
        if (!type.equals("hello") && !type.equals("ack") && !type.equals("halfsecret") && !type.equals("msg") && !type.equals("bye"))
        {
            return false;
        }

        return true;
    }
}
