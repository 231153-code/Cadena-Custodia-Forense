package org.example.sustcustodia.storage;

import java.nio.file.Path;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sust.storage")
public record EvidenceStorageProperties(Path root) {
}
