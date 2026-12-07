package org.example.service;

import lombok.NoArgsConstructor;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.AllArgsConstructor;
import lombok.Getter;
import org.example.dto.Algorithm;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class AlgorithmService {
    private final ObjectMapper objectMapper;

    @Value("${client.algorithms}")
    private String algorithmsJson;

    @Autowired
    public AlgorithmService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }


    @Getter
    private List<Algorithm> supportedAlgorithms;

    public AlgorithmService(List<Algorithm> supportedAlgorithms) {
        this.objectMapper = new ObjectMapper();
        this.supportedAlgorithms = new ArrayList<>(supportedAlgorithms);
    }

    public void updateAlgorithms(List<Algorithm> newAlgorithms) {
        List<Algorithm> updated = new ArrayList<>(newAlgorithms);
        this.supportedAlgorithms = List.copyOf(updated);
    }

    @PostConstruct
    public void init() throws Exception {
        List<Algorithm> parsed = objectMapper.readValue(
                algorithmsJson,
                new TypeReference<List<Algorithm>>() {
                }
        );

        this.supportedAlgorithms = List.copyOf(parsed);
    }

    public Algorithm chooseAlgorithm(List<Algorithm> initiatorAlgorithms) {
        if (initiatorAlgorithms == null) {
            return null;
        }
        for (Algorithm candidate : initiatorAlgorithms) {
            if (supportedAlgorithms.contains(candidate)) {
                return candidate;
            }
        }
        return null;
    }
}
