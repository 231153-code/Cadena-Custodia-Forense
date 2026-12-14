package org.example.sustcustodia.security;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sust.security.jwt")
public record JwtProperties(
    String secretBase64,
    String issuer,
    Duration accessTokenTtl
) {
}
