package org.example.sustcustodia.security;

import java.net.URI;
import java.util.Base64;
import java.util.List;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.nimbusds.jose.proc.SecurityContext;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import org.example.sustcustodia.api.ApiErrorResponse;
import org.example.sustcustodia.persistence.UserAccountRepository;
import org.example.sustcustodia.security.UserCredential;
import org.example.sustcustodia.security.UserIdentity;

@Configuration
@EnableConfigurationProperties({
    JwtProperties.class,
    BootstrapAdminProperties.class,
    BootstrapCustodianProperties.class
})
public class SecurityConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    UserDetailsService userDetailsService(UserAccountRepository userAccountRepository) {
        return username -> {
            UserCredential credential = userAccountRepository.findCredentialByUsername(username)
                .filter(UserCredential::active)
                .orElseThrow(() -> new UsernameNotFoundException("Invalid username or password"));
            String[] authorities = credential.roles().stream()
                .map(role -> "ROLE_" + role)
                .toArray(String[]::new);
            return User.withUsername(credential.username())
                .password(credential.passwordHash())
                .authorities(authorities)
                .build();
        };
    }

    @Bean
    AuthenticationManager authenticationManager(
        UserDetailsService userDetailsService,
        PasswordEncoder passwordEncoder
    ) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        return new ProviderManager(provider);
    }

    @Bean
    SecretKey jwtSecretKey(JwtProperties properties) {
        if (properties.secretBase64() == null || properties.secretBase64().isBlank()) {
            throw new IllegalStateException("Configure JWT_SECRET_BASE64 con una clave aleatoria de 32 bytes.");
        }
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(properties.secretBase64());
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("JWT_SECRET_BASE64 no contiene Base64 válido.", exception);
        }
        if (keyBytes.length < 32) {
            throw new IllegalStateException("JWT_SECRET_BASE64 debe decodificar al menos 32 bytes.");
        }
        return new SecretKeySpec(keyBytes, "HmacSHA256");
    }

    @Bean
    JwtEncoder jwtEncoder(SecretKey jwtSecretKey) {
        return new NimbusJwtEncoder(new ImmutableSecret<SecurityContext>(jwtSecretKey));
    }

    @Bean
    JwtDecoder jwtDecoder(SecretKey jwtSecretKey, JwtProperties properties) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(jwtSecretKey)
            .macAlgorithm(MacAlgorithm.HS256)
            .build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(properties.issuer()));
        return decoder;
    }

    @Bean
    JwtAuthenticationConverter jwtAuthenticationConverter(UserAccountRepository userAccountRepository) {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            UserIdentity identity = findActiveIdentity(userAccountRepository, jwt);
            return identity.roles().stream()
                .<GrantedAuthority>map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                .toList();
        });
        converter.setPrincipalClaimName("sub");
        return converter;
    }

    @Bean
    SecurityFilterChain securityFilterChain(
        HttpSecurity http,
        JwtAuthenticationConverter jwtAuthenticationConverter,
        CorsConfigurationSource corsConfigurationSource,
        ObjectMapper objectMapper
    ) throws Exception {
        AuthenticationEntryPoint unauthorizedHandler = (request, response, exception) ->
            writeSecurityError(response, objectMapper, HttpStatus.UNAUTHORIZED,
                "No autenticado", "Se requiere autenticación válida.");
        AccessDeniedHandler forbiddenHandler = (request, response, exception) ->
            writeSecurityError(response, objectMapper, HttpStatus.FORBIDDEN,
                "Acceso denegado", "No tiene permiso para realizar esta operación.");

        http
            .csrf(AbstractHttpConfigurer::disable)
            .cors(cors -> cors.configurationSource(corsConfigurationSource))
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(authorize -> authorize
                .requestMatchers(HttpMethod.POST, "/api/auth/login").permitAll()
                .requestMatchers(HttpMethod.GET, "/actuator/health").permitAll()
                .requestMatchers("/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html").permitAll()
                .requestMatchers("/api/auth/me").authenticated()
                .requestMatchers(HttpMethod.GET, "/api/auditoria/verificar")
                    .hasAnyRole("ADMINISTRADOR", "AUDITOR")
                .requestMatchers(HttpMethod.GET,
                    "/api/sust/configuracion",
                    "/api/sust/seguimientos/*",
                    "/api/sust/seguimientos/*/vinculacion",
                    "/api/sust/operaciones/*")
                    .hasAnyRole("ADMINISTRADOR", "REGISTRADOR", "AUDITOR")
                .requestMatchers(HttpMethod.POST, "/api/sust/seguimientos/*/evidencias")
                    .hasAnyRole("ADMINISTRADOR", "REGISTRADOR")
                .requestMatchers(HttpMethod.PUT, "/api/sust/seguimientos/*/id-tracking")
                    .hasRole("ADMINISTRADOR")
                .requestMatchers(HttpMethod.POST,
                    "/api/sust/seguimientos",
                    "/api/sust/seguimientos/*/eventos")
                    .hasRole("ADMINISTRADOR")
                .requestMatchers(HttpMethod.POST, "/api/evidencias")
                    .hasAnyRole("ADMINISTRADOR", "REGISTRADOR")
                .requestMatchers(HttpMethod.GET, "/api/evidencias/*/verificar")
                    .hasAnyRole("ADMINISTRADOR", "AUDITOR")
                .requestMatchers(HttpMethod.POST, "/api/evidencias/*/eventos")
                    .hasAnyRole("ADMINISTRADOR", "REGISTRADOR", "CUSTODIO")
                .requestMatchers(HttpMethod.GET, "/api/evidencias", "/api/evidencias/**")
                    .hasAnyRole("ADMINISTRADOR", "REGISTRADOR", "CUSTODIO", "AUDITOR")
                .anyRequest().denyAll()
            )
            .oauth2ResourceServer(resourceServer -> resourceServer
                .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter))
                .authenticationEntryPoint(unauthorizedHandler)
                .accessDeniedHandler(forbiddenHandler)
            )
            .exceptionHandling(exceptions -> exceptions
                .authenticationEntryPoint(unauthorizedHandler)
                .accessDeniedHandler(forbiddenHandler)
            );
        return http.build();
    }

    private void writeSecurityError(
        jakarta.servlet.http.HttpServletResponse response,
        ObjectMapper objectMapper,
        HttpStatus status,
        String error,
        String message
    ) throws java.io.IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(
            response.getOutputStream(),
            new ApiErrorResponse(status.value(), error, message)
        );
    }

    @Bean
    CorsConfigurationSource corsConfigurationSource(
        @Value("${sust.security.cors.allowed-origins:}") String configuredOrigins
    ) {
        List<String> origins = configuredOrigins.isBlank()
            ? List.of()
            : configuredOrigins.lines()
                .flatMap(line -> java.util.Arrays.stream(line.split(",")))
                .map(String::trim)
                .filter(origin -> !origin.isEmpty())
                .peek(this::validateOrigin)
                .toList();

        CorsConfiguration cors = new CorsConfiguration();
        cors.setAllowedOrigins(origins);
        cors.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
        cors.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        cors.setExposedHeaders(List.of("Content-Disposition"));
        cors.setAllowCredentials(false);
        cors.setMaxAge(600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", cors);
        return source;
    }

    private UserIdentity findActiveIdentity(UserAccountRepository userAccountRepository, Jwt jwt) {
        return userAccountRepository.findIdentityById(jwt.getSubject())
            .orElseThrow(() -> new BadCredentialsException("Bearer token subject is not active"));
    }

    private void validateOrigin(String origin) {
        URI uri;
        try {
            uri = URI.create(origin);
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("CORS origin must be an exact HTTP(S) origin.", exception);
        }
        if (origin.contains("*")
            || !List.of("http", "https").contains(uri.getScheme())
            || uri.getHost() == null
            || uri.getRawUserInfo() != null
            || uri.getRawQuery() != null
            || (uri.getRawPath() != null && !uri.getRawPath().isEmpty())) {
            throw new IllegalStateException("CORS origin must be an exact HTTP(S) origin without a path.");
        }
    }
}
