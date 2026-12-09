package dev.securemcp.auth.users;

import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {

    private static final RowMapper<UserAccount> MAPPER = (rs, rowNum) -> new UserAccount(
            rs.getObject("id", UUID.class), rs.getString("username"), rs.getString("password_hash"),
            Role.fromDb(rs.getString("role")), rs.getBoolean("enabled"));

    private final JdbcClient jdbc;

    public UserRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<UserAccount> findByUsername(String username) {
        return jdbc.sql("SELECT id, username, password_hash, role, enabled FROM users WHERE username = :username")
                .param("username", UserAccount.normalize(username))
                .query(MAPPER)
                .optional();
    }

    /** Creates the user, or resets the password hash and role of an existing one. */
    public UserAccount upsert(String username, String passwordHash, Role role) {
        return jdbc.sql("""
                        INSERT INTO users (username, password_hash, role) VALUES (:username, :hash, :role)
                        ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role
                        RETURNING id, username, password_hash, role, enabled""")
                .param("username", UserAccount.normalize(username))
                .param("hash", passwordHash)
                .param("role", role.dbValue())
                .query(MAPPER)
                .single();
    }

    public void updatePasswordHash(String username, String passwordHash) {
        jdbc.sql("UPDATE users SET password_hash = :hash WHERE username = :username")
                .param("username", UserAccount.normalize(username))
                .param("hash", passwordHash)
                .update();
    }
}
