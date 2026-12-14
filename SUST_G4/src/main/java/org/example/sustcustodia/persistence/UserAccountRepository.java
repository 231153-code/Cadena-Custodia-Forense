package org.example.sustcustodia.persistence;

import java.util.List;
import java.util.Optional;

import org.example.sustcustodia.security.UserCredential;
import org.example.sustcustodia.security.UserIdentity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserAccountRepository {

    private final JdbcTemplate jdbcTemplate;

    public UserAccountRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<UserCredential> findCredentialByUsername(String username) {
        List<UserCredential> matches = jdbcTemplate.query(
            """
                SELECT user_id, username, password_hash, status
                FROM users
                WHERE username = ? COLLATE NOCASE
                """,
            (resultSet, rowNumber) -> new UserCredential(
                resultSet.getString("user_id"),
                resultSet.getString("username"),
                resultSet.getString("password_hash"),
                "ACTIVE".equals(resultSet.getString("status")),
                findRoles(resultSet.getString("user_id"))
            ),
            username
        );
        return matches.stream().findFirst();
    }

    public Optional<UserIdentity> findIdentityById(String userId) {
        List<UserIdentity> matches = jdbcTemplate.query(
            """
                SELECT user_id, username, full_name, email
                FROM users
                WHERE user_id = ? AND status = 'ACTIVE'
                """,
            (resultSet, rowNumber) -> new UserIdentity(
                resultSet.getString("user_id"),
                resultSet.getString("username"),
                resultSet.getString("full_name"),
                resultSet.getString("email"),
                findRoles(resultSet.getString("user_id"))
            ),
            userId
        );
        return matches.stream().findFirst();
    }

    public Optional<UserIdentity> findIdentityByUsername(String username) {
        List<UserIdentity> matches = jdbcTemplate.query(
            """
                SELECT user_id, username, full_name, email
                FROM users
                WHERE username = ? COLLATE NOCASE AND status = 'ACTIVE'
                """,
            (resultSet, rowNumber) -> new UserIdentity(
                resultSet.getString("user_id"),
                resultSet.getString("username"),
                resultSet.getString("full_name"),
                resultSet.getString("email"),
                findRoles(resultSet.getString("user_id"))
            ),
            username
        );
        return matches.stream().findFirst();
    }

    public boolean hasActiveAdministrator() {
        Integer count = jdbcTemplate.queryForObject(
            """
                SELECT COUNT(*)
                FROM users AS user
                JOIN user_roles AS assignment ON assignment.user_id = user.user_id
                WHERE user.status = 'ACTIVE'
                  AND assignment.role_code = 'ADMINISTRADOR'
                """,
            Integer.class
        );
        return count != null && count > 0;
    }

    public void insertBootstrapAdministrator(
        String userId,
        String username,
        String fullName,
        String email,
        String passwordHash,
        String timestamp
    ) {
        jdbcTemplate.update(
            """
                INSERT INTO users (
                    user_id, username, full_name, email, password_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
            userId,
            username,
            fullName,
            email,
            passwordHash,
            timestamp,
            timestamp
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, 'ADMINISTRADOR')",
            userId
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, 'REGISTRADOR')",
            userId
        );
    }

    public void insertBootstrapCustodian(
        String userId,
        String username,
        String fullName,
        String email,
        String passwordHash,
        String timestamp
    ) {
        jdbcTemplate.update(
            """
                INSERT INTO users (
                    user_id, username, full_name, email, password_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
            userId,
            username,
            fullName,
            email,
            passwordHash,
            timestamp,
            timestamp
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, 'CUSTODIO')",
            userId
        );
    }

    private List<String> findRoles(String userId) {
        return jdbcTemplate.queryForList(
            "SELECT role_code FROM user_roles WHERE user_id = ? ORDER BY role_code",
            String.class,
            userId
        );
    }
}
