package com.bishwajeet.identity.orders.api;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import com.fasterxml.jackson.databind.ObjectMapper;

@SpringBootTest(properties = "orders.rate-limit.capacity=1000")
@AutoConfigureMockMvc
class OrderControllerSecurityTest {

    private static final String ORDER = "{\"product\":\"Laptop stand\",\"amount\":49.99}";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private ObjectMapper objectMapper;

    private static RequestPostProcessor userToken(String subject, String... authorities) {
        return jwt().jwt(j -> j.subject(subject).claim("roles", List.of("USER")))
                .authorities(java.util.Arrays.stream(authorities)
                        .<GrantedAuthority>map(SimpleGrantedAuthority::new).toList());
    }

    @Test
    void requestWithoutTokenIsUnauthorized() throws Exception {
        mvc.perform(get("/api/v1/orders/mine")).andExpect(status().isUnauthorized());
    }

    @Test
    void userWithWriteScopeCanCreateAndReadOwnOrder() throws Exception {
        String body = mvc.perform(post("/api/v1/orders")
                        .with(userToken("alice", "SCOPE_orders.write", "SCOPE_orders.read", "ROLE_USER"))
                        .contentType(MediaType.APPLICATION_JSON).content(ORDER))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.owner").value("alice"))
                .andReturn().getResponse().getContentAsString();
        String id = objectMapper.readTree(body).get("id").asText();

        mvc.perform(get("/api/v1/orders/{id}", id).with(userToken("alice", "SCOPE_orders.read", "ROLE_USER")))
                .andExpect(status().isOk());

        // another user gets 404, not 403, so ids cannot be probed
        mvc.perform(get("/api/v1/orders/{id}", id).with(userToken("bob", "SCOPE_orders.read", "ROLE_USER")))
                .andExpect(status().isNotFound());
    }

    @Test
    void readOnlyTokenCannotCreate() throws Exception {
        mvc.perform(post("/api/v1/orders")
                        .with(userToken("alice", "SCOPE_orders.read", "ROLE_USER"))
                        .contentType(MediaType.APPLICATION_JSON).content(ORDER))
                .andExpect(status().isForbidden());
    }

    @Test
    void machineClientWithoutUserRoleCannotCreate() throws Exception {
        mvc.perform(post("/api/v1/orders")
                        .with(jwt().jwt(j -> j.subject("reporting-service"))
                                .authorities(new SimpleGrantedAuthority("SCOPE_orders.write")))
                        .contentType(MediaType.APPLICATION_JSON).content(ORDER))
                .andExpect(status().isForbidden());
    }

    @Test
    void onlyAdminsCanListAllOrdersAndCancel() throws Exception {
        mvc.perform(get("/api/v1/orders").with(userToken("alice", "SCOPE_orders.read", "ROLE_USER")))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/v1/orders")
                        .with(userToken("admin", "SCOPE_orders.read", "ROLE_USER", "ROLE_ADMIN")))
                .andExpect(status().isOk());

        mvc.perform(delete("/api/v1/orders/{id}", java.util.UUID.randomUUID())
                        .with(userToken("alice", "SCOPE_orders.write", "ROLE_USER")))
                .andExpect(status().isForbidden());
    }

    @Test
    void invalidOrderIsBadRequest() throws Exception {
        mvc.perform(post("/api/v1/orders")
                        .with(userToken("alice", "SCOPE_orders.write", "ROLE_USER"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"product\":\"\",\"amount\":0}"))
                .andExpect(status().isBadRequest());
    }
}
