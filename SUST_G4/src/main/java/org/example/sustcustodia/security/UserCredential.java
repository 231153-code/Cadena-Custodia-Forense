package org.example.sustcustodia.security;

import java.util.List;

public final class UserCredential {

    private final String userId;
    private final String username;
    private final String passwordHash;
    private final boolean active;
    private final List<String> roles;

    public UserCredential(
        String userId,
        String username,
        String passwordHash,
        boolean active,
        List<String> roles
    ) {
        this.userId = userId;
        this.username = username;
        this.passwordHash = passwordHash;
        this.active = active;
        this.roles = List.copyOf(roles);
    }

    public String userId() {
        return userId;
    }

    public String username() {
        return username;
    }

    public String passwordHash() {
        return passwordHash;
    }

    public boolean active() {
        return active;
    }

    public List<String> roles() {
        return roles;
    }

    @Override
    public String toString() {
        return "UserCredential[userId=" + userId + ", username=" + username
            + ", passwordHash=[REDACTED], active=" + active + ", roles=" + roles + "]";
    }
}
