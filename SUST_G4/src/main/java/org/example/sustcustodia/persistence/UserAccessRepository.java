package org.example.sustcustodia.persistence;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;

import org.example.sustcustodia.exception.AuthorizationException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.exception.UserNotFoundException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserAccessRepository {

    private final JdbcTemplate jdbcTemplate;

    public UserAccessRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public String requireActiveUserWithRole(String userId, String role, String permission) {
        return requireActiveUserWithAnyRole(userId, List.of(role), permission);
    }

    public Set<String> activeRoles(String userId) {
        return Set.copyOf(jdbcTemplate.queryForList(
            """
                SELECT assignment.role_code
                FROM user_roles AS assignment
                JOIN users AS user ON user.user_id = assignment.user_id
                WHERE assignment.user_id = ? AND user.status = 'ACTIVE'
                """,
            String.class,
            userId
        ));
    }

    public String requireActiveUserWithAnyRole(
        String userId,
        Collection<String> roles,
        String permission
    ) {
        if (userId == null || userId.isBlank()) {
            throw new ForensicValidationException("El identificador del usuario es obligatorio");
        }
        if (roles.isEmpty()) {
            throw new IllegalArgumentException("Se requiere al menos un rol");
        }

        Integer activeUserCount = jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM users WHERE user_id = ? AND status = 'ACTIVE'",
            Integer.class,
            userId
        );
        if (activeUserCount == null || activeUserCount == 0) {
            throw new UserNotFoundException(userId);
        }

        String placeholders = String.join(",", java.util.Collections.nCopies(roles.size(), "?"));
        List<Object> parameters = new ArrayList<>();
        parameters.add(userId);
        parameters.addAll(roles);
        Integer matchingRoleCount = jdbcTemplate.queryForObject(
            """
                SELECT COUNT(*)
                FROM user_roles
                WHERE user_id = ?
                  AND role_code IN (%s)
                """.formatted(placeholders),
            Integer.class,
            parameters.toArray()
        );
        if (matchingRoleCount == null || matchingRoleCount == 0) {
            throw new AuthorizationException(
                "El usuario " + userId + " no tiene permiso para " + permission
            );
        }

        return jdbcTemplate.queryForObject(
            "SELECT full_name FROM users WHERE user_id = ? AND status = 'ACTIVE'",
            String.class,
            userId
        );
    }
}
