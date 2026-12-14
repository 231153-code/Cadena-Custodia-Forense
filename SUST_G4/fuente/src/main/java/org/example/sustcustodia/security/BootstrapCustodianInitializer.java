package org.example.sustcustodia.security;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Instant;
import java.util.Optional;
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
public class BootstrapCustodianInitializer implements ApplicationRunner {

    private final BootstrapCustodianProperties properties;
    private final UserAccountRepository userAccountRepository;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactionTemplate;

    public BootstrapCustodianInitializer(
        BootstrapCustodianProperties properties,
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
        if (isUnconfigured()) {
            return;
        }
        if (existingUserIsActive()) {
            return;
        }
        validateBootstrapConfiguration();

        String passwordHash = passwordEncoder.encode(properties.password());
        String timestamp = ForensicTimestamp.formatUtcMillis(Instant.now());
        transactionTemplate.execute(status -> {
            if (existingUserIsActive()) {
                return null;
            }
            userAccountRepository.insertBootstrapCustodian(
                UUID.randomUUID().toString(),
                properties.username(),
                properties.fullName(),
                properties.email(),
                passwordHash,
                timestamp
            );
            return null;
        });
    }

    private boolean existingUserIsActive() {
        if (isBlank(properties.username())) {
            return false;
        }
        Optional<UserCredential> existing =
            userAccountRepository.findCredentialByUsername(properties.username());
        if (existing.isEmpty()) {
            return false;
        }
        if (existing.get().active()) {
            return true;
        }
        throw new IllegalStateException(
            "FIRST_CUSTODIAN_USERNAME ya pertenece a un usuario inactivo."
        );
    }

    private void validateBootstrapConfiguration() {
        if (isBlank(properties.username())
            || isBlank(properties.password())
            || isBlank(properties.fullName())
            || isBlank(properties.email())) {
            throw new IllegalStateException(
                "Configure FIRST_CUSTODIAN_USERNAME, FIRST_CUSTODIAN_PASSWORD, "
                    + "FIRST_CUSTODIAN_FULL_NAME y FIRST_CUSTODIAN_EMAIL."
            );
        }
        if (properties.username().chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalStateException("FIRST_CUSTODIAN_USERNAME no puede contener espacios.");
        }
        if (!Normalizer.isNormalized(properties.fullName(), Normalizer.Form.NFC)) {
            throw new IllegalStateException(
                "FIRST_CUSTODIAN_FULL_NAME debe estar normalizado en NFC."
            );
        }
        if (!properties.email().contains("@")) {
            throw new IllegalStateException("FIRST_CUSTODIAN_EMAIL no tiene un formato válido.");
        }

        int passwordBytes = properties.password().getBytes(StandardCharsets.UTF_8).length;
        if (passwordBytes < 16 || passwordBytes > 72) {
            throw new IllegalStateException(
                "FIRST_CUSTODIAN_PASSWORD debe tener entre 16 y 72 bytes UTF-8 para BCrypt."
            );
        }
    }

    private boolean isUnconfigured() {
        return isBlank(properties.username())
            && isBlank(properties.password())
            && isBlank(properties.fullName())
            && isBlank(properties.email());
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
