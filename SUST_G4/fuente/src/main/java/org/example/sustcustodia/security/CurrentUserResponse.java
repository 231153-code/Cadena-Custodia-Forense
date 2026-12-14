package org.example.sustcustodia.security;

import java.util.List;

public record CurrentUserResponse(
    String userId,
    String username,
    String fullName,
    String email,
    List<String> roles
) {
    public CurrentUserResponse {
        roles = List.copyOf(roles);
    }

    public static CurrentUserResponse from(UserIdentity user) {
        return new CurrentUserResponse(
            user.userId(),
            user.username(),
            user.fullName(),
            user.email(),
            user.roles()
        );
    }
}
