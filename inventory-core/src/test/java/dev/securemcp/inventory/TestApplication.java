package dev.securemcp.inventory;

import org.springframework.boot.SpringBootConfiguration;

/**
 * inventory-core is a library with no application class; slice tests such as
 * {@code @JdbcTest} need one to anchor their configuration. Deliberately no
 * {@code @EnableAutoConfiguration}: the slice decides which auto-configuration applies.
 */
@SpringBootConfiguration
class TestApplication {
}
