package org.example.sustcustodia.security;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.example.sustcustodia.persistence.UserAccountRepository;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;

class BootstrapCustodianInitializerTest {

    @Test
    void doesNothingWhenBootstrapIsNotConfigured() {
        UserAccountRepository repository = mock(UserAccountRepository.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        PlatformTransactionManager transactionManager = mock(PlatformTransactionManager.class);
        BootstrapCustodianInitializer initializer = new BootstrapCustodianInitializer(
            new BootstrapCustodianProperties("", "", "", ""),
            repository,
            passwordEncoder,
            transactionManager
        );

        initializer.run(new DefaultApplicationArguments());

        verifyNoInteractions(repository, passwordEncoder, transactionManager);
    }

    @Test
    void rejectsPasswordShorterThanSixteenUtf8Bytes() {
        UserAccountRepository repository = mock(UserAccountRepository.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        PlatformTransactionManager transactionManager = mock(PlatformTransactionManager.class);
        when(repository.findCredentialByUsername("new-custodian")).thenReturn(Optional.empty());
        BootstrapCustodianInitializer initializer = new BootstrapCustodianInitializer(
            new BootstrapCustodianProperties(
                "new-custodian",
                "é".repeat(7),
                "Valid Custodian",
                "custodian@example.test"
            ),
            repository,
            passwordEncoder,
            transactionManager
        );

        assertThrows(
            IllegalStateException.class,
            () -> initializer.run(new DefaultApplicationArguments())
        );

        verify(passwordEncoder, never()).encode("é".repeat(7));
        verify(repository, never()).insertBootstrapCustodian(
            anyString(),
            anyString(),
            anyString(),
            anyString(),
            anyString(),
            anyString()
        );
    }
}
