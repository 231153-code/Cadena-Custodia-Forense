package org.example.sustcustodia.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sust.bootstrap-admin")
public record BootstrapAdminProperties(
    String username,
    String password,
    String fullName,
    String email
) {
}
