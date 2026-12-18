package com.bishwajeet.identity.orders.api;

import java.math.BigDecimal;
import java.net.URI;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Small API that exists to demonstrate authorisation rules:
 * <ul>
 *   <li>reading needs the orders.read scope</li>
 *   <li>creating needs orders.write and a signed-in user (not a machine client)</li>
 *   <li>users see their own orders; admins can see and cancel any order</li>
 * </ul>
 * Storage is in-memory on purpose: the point of this service is the security layer.
 */
@RestController
@RequestMapping("/api/v1/orders")
public class OrderController {

    private final Map<UUID, Order> orders = new ConcurrentHashMap<>();

    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_orders.read') and hasRole('ADMIN')")
    public Collection<Order> all() {
        return orders.values();
    }

    @GetMapping("/mine")
    @PreAuthorize("hasAuthority('SCOPE_orders.read')")
    public List<Order> mine(@AuthenticationPrincipal Jwt jwt) {
        return orders.values().stream().filter(o -> o.owner().equals(jwt.getSubject())).toList();
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_orders.read')")
    public ResponseEntity<Order> get(@PathVariable UUID id, @AuthenticationPrincipal Jwt jwt) {
        Order order = orders.get(id);
        if (order == null || !canSee(order, jwt)) {
            // 404 rather than 403, so callers cannot probe which ids exist
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(order);
    }

    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_orders.write') and hasRole('USER')")
    public ResponseEntity<Order> create(@Valid @RequestBody CreateOrderRequest request, @AuthenticationPrincipal Jwt jwt) {
        Order order = new Order(UUID.randomUUID(), jwt.getSubject(), request.product(), request.amount(), Instant.now());
        orders.put(order.id(), order);
        return ResponseEntity.created(URI.create("/api/v1/orders/" + order.id())).body(order);
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> cancel(@PathVariable UUID id) {
        return orders.remove(id) == null ? ResponseEntity.notFound().build() : ResponseEntity.noContent().build();
    }

    private static boolean canSee(Order order, Jwt jwt) {
        List<String> roles = jwt.getClaimAsStringList("roles");
        return order.owner().equals(jwt.getSubject()) || (roles != null && roles.contains("ADMIN"));
    }

    public record CreateOrderRequest(@NotBlank String product, @NotNull @DecimalMin("0.01") BigDecimal amount) {
    }

    public record Order(UUID id, String owner, String product, BigDecimal amount, Instant createdAt) {
    }
}
