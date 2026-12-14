package org.example.sustcustodia;

import org.springframework.test.context.DynamicPropertyRegistry;

final class TestSecurityProperties {

    static final String JWT_SECRET_BASE64 =
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    static final String BOOTSTRAP_USERNAME = "bootstrap-test-admin";
    static final String BOOTSTRAP_PASSWORD = "Test-only-password-9F4c2!";

    private TestSecurityProperties() {
    }

    static void register(DynamicPropertyRegistry registry) {
        registry.add("JWT_SECRET_BASE64", () -> JWT_SECRET_BASE64);
        registry.add("FIRST_ADMIN_USERNAME", () -> BOOTSTRAP_USERNAME);
        registry.add("FIRST_ADMIN_PASSWORD", () -> BOOTSTRAP_PASSWORD);
        registry.add("FIRST_ADMIN_FULL_NAME", () -> "Bootstrap Test Administrator");
        registry.add("FIRST_ADMIN_EMAIL", () -> "bootstrap-admin@example.test");
    }
}
