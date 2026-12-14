package org.example.sustcustodia.security;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Instant;
import java.util.UUID;

import org.example.sustcustodia.crypto.ForensicTimestamp;
import org.example.sustcustodia.persistence.UserAccountRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Component
public class FirstAdministratorInitializer implements ApplicationRunner {

    private final BootstrapAdminProperties properties;
    private final UserAccountRepository userAccountRepository;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactionTemplate;

    public FirstAdministratorInitializer(
        BootstrapAdminProperties properties,
        UserAccountRepository userAccountRepository,
        PasswordEncoder passwordEncoder,
        PlatformTransactionManager transactionManager
    ) {
        this.properties = properties;
        this.userAccountRepository = userAccountRepository;
        this.passwordEncoder = passwordEncoder;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    @Override
    public void run(ApplicationArguments arguments) {
        if (userAccountRepository.hasActiveAdministrator()) {
            return;
        }
        validateBootstrapConfiguration();

        String passwordHash = passwordEncoder.encode(properties.password());
        String timestamp = ForensicTimestamp.formatUtcMillis(Instant.now());
        transactionTemplate.execute(status -> {
            if (!userAccountRepository.hasActiveAdministrator()) {
                userAccountRepository.insertBootstrapAdministrator(
                    UUID.randomUUID().toString(),
                    properties.username(),
                    properties.fullName(),
                    properties.email(),
                    passwordHash,
                    timestamp
                );
            }
            return null;
        });
    }

    private void validateBootstrapConfiguration() {
        if (isBlank(properties.username())
            || isBlank(properties.password())
            || isBlank(properties.fullName())
            || isBlank(properties.email())) {
            throw new IllegalStateException(
                "No existe un administrador activo. Configure FIRST_ADMIN_USERNAME, "
                    + "FIRST_ADMIN_PASSWORD, FIRST_ADMIN_FULL_NAME y FIRST_ADMIN_EMAIL."
            );
        }
        if (properties.username().chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalStateException("FIRST_ADMIN_USERNAME no puede contener espacios.");
        }
        if (!Normalizer.isNormalized(properties.fullName(), Normalizer.Form.NFC)) {
            throw new IllegalStateException("FIRST_ADMIN_FULL_NAME debe estar normalizado en NFC.");
        }
        if (!properties.email().contains("@")) {
            throw new IllegalStateException("FIRST_ADMIN_EMAIL no tiene un formato válido.");
        }

        int passwordBytes = properties.password().getBytes(StandardCharsets.UTF_8).length;
        if (passwordBytes < 16 || passwordBytes > 72) {
            throw new IllegalStateException(
                "FIRST_ADMIN_PASSWORD debe tener entre 16 y 72 bytes UTF-8 para BCrypt."
            );
        }
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
