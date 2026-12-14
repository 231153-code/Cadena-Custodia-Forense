package org.example.sustcustodia.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sust.bootstrap-custodian")
public record BootstrapCustodianProperties(
    String username,
    String password,
    String fullName,
    String email
) {
}
