package org.example.sustcustodia.audit;

import java.nio.file.Path;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sust.audit")
public record ForensicAuditProperties(Path logPath, Path helperPath) {
}
