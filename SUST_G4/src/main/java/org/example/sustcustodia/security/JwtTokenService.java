package org.example.sustcustodia.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

@Service
public class JwtTokenService {

    private final JwtEncoder jwtEncoder;
    private final JwtProperties properties;
    private final Clock clock;

    @Autowired
    public JwtTokenService(JwtEncoder jwtEncoder, JwtProperties properties) {
        this(jwtEncoder, properties, Clock.systemUTC());
    }

    JwtTokenService(JwtEncoder jwtEncoder, JwtProperties properties, Clock clock) {
        this.jwtEncoder = jwtEncoder;
        this.properties = properties;
        this.clock = clock;
        if (properties.accessTokenTtl() == null
            || properties.accessTokenTtl().isZero()
            || properties.accessTokenTtl().isNegative()
            || properties.accessTokenTtl().compareTo(Duration.ofHours(1)) > 0) {
            throw new IllegalStateException("JWT_ACCESS_TOKEN_TTL debe ser mayor que cero y como máximo PT1H.");
        }
    }

    public IssuedToken issue(UserIdentity identity) {
        Instant issuedAt = clock.instant();
        Instant expiresAt = issuedAt.plus(properties.accessTokenTtl());
        JwtClaimsSet claims = JwtClaimsSet.builder()
            .issuer(properties.issuer())
            .subject(identity.userId())
            .issuedAt(issuedAt)
            .expiresAt(expiresAt)
            .claim("username", identity.username())
            .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        String encodedToken = jwtEncoder.encode(
            JwtEncoderParameters.from(header, claims)
        ).getTokenValue();
        return new IssuedToken(encodedToken, properties.accessTokenTtl().toSeconds());
    }

    public record IssuedToken(String value, long expiresInSeconds) {
    }
}
