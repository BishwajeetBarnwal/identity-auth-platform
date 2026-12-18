package com.bishwajeet.identity.orders.ratelimit;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * @param capacity        burst size per caller
 * @param refillPerSecond sustained requests per second per caller
 */
@ConfigurationProperties(prefix = "orders.rate-limit")
public record RateLimitProperties(
        @DefaultValue("20") int capacity,
        @DefaultValue("10") double refillPerSecond) {
}
