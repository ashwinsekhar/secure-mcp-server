package dev.securemcp.inventory;

import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/**
 * Everything an application needs from this module, imported explicitly rather than found
 * by component scanning, so the list of beans is visible in one place.
 */
@Configuration(proxyBeanMethods = false)
@Import({WarehouseRepository.class, ItemRepository.class, StockLevelRepository.class, AuditEventRepository.class,
        ReservationRepository.class, ReservationService.class})
public class InventoryCoreConfiguration {
}
