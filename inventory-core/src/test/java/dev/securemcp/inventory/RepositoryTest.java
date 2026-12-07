package dev.securemcp.inventory;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;

/**
 * JDBC slice against the Testcontainers Postgres, with Flyway applied and all repositories.
 * Each test runs in a transaction that is rolled back, so tests can change data freely.
 * Every class uses the same annotation, so Spring caches one context (and one container).
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@JdbcTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({PostgresTestConfiguration.class, WarehouseRepository.class, ItemRepository.class,
        StockLevelRepository.class, AuditEventRepository.class})
@interface RepositoryTest {
}
