package com.bishwajeet.identity.orders.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class JwtAuthoritiesTest {

    @Test
    void scopesAndRolesBecomeAuthorities() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .subject("alice")
                .claim("scope", "orders.read orders.write")
                .claim("roles", List.of("USER", "ADMIN"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60))
                .build();

        List<String> authorities = SecurityConfig.jwtAuthenticationConverter().convert(jwt).getAuthorities()
                .stream().map(GrantedAuthority::getAuthority).toList();

        assertThat(authorities).containsExactlyInAnyOrder(
                "SCOPE_orders.read", "SCOPE_orders.write", "ROLE_USER", "ROLE_ADMIN");
    }

    @Test
    void machineTokenHasOnlyScopes() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .subject("reporting-service")
                .claim("scope", List.of("orders.read"))
                .build();

        List<String> authorities = SecurityConfig.jwtAuthenticationConverter().convert(jwt).getAuthorities()
                .stream().map(GrantedAuthority::getAuthority).toList();

        assertThat(authorities).containsExactly("SCOPE_orders.read");
    }
}
