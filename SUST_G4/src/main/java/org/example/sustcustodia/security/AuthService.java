package org.example.sustcustodia.security;

import java.nio.charset.StandardCharsets;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import org.example.sustcustodia.persistence.UserAccountRepository;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserAccountRepository userAccountRepository;
    private final JwtTokenService jwtTokenService;

    public AuthService(
        AuthenticationManager authenticationManager,
        UserAccountRepository userAccountRepository,
        JwtTokenService jwtTokenService
    ) {
        this.authenticationManager = authenticationManager;
        this.userAccountRepository = userAccountRepository;
        this.jwtTokenService = jwtTokenService;
    }

    public LoginResult login(String username, String password) {
        if (password == null
            || password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new BadCredentialsException("Invalid username or password");
        }

        Authentication authentication = authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(username, password)
        );
        String authenticatedUsername = ((UserDetails) authentication.getPrincipal()).getUsername();
        UserIdentity identity = userAccountRepository.findIdentityByUsername(authenticatedUsername)
            .orElseThrow(() -> new BadCredentialsException("Invalid username or password"));
        JwtTokenService.IssuedToken token = jwtTokenService.issue(identity);
        return new LoginResult(
            token.value(),
            "Bearer",
            token.expiresInSeconds()
        );
    }

    public UserIdentity currentUser(String userId) {
        return userAccountRepository.findIdentityById(userId)
            .orElseThrow(() -> new BadCredentialsException("The authenticated account is not active"));
    }

    public record LoginResult(String accessToken, String tokenType, long expiresIn) {
    }
}
