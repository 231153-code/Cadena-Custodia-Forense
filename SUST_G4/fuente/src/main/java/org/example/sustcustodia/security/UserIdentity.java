package org.example.sustcustodia.security;

import java.util.List;

public record UserIdentity(
    String userId,
    String username,
    String fullName,
    String email,
    List<String> roles
) {
    public UserIdentity {
        roles = List.copyOf(roles);
    }
}
