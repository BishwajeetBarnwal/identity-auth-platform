package com.bishwajeet.identity.authserver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import com.bishwajeet.identity.authserver.user.AppUserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthServerIntegrationTest {

    @Autowired
    private MockMvc mvc;
    @Autowired
    private JwtDecoder jwtDecoder;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private AppUserRepository users;

    @Test
    void clientCredentialsGrantIssuesSignedJwtWithScope() throws Exception {
        String body = mvc.perform(post("/oauth2/token")
                        .with(httpBasic("reporting-service", "test-secret"))
                        .param("grant_type", "client_credentials")
                        .param("scope", "orders.read"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andReturn().getResponse().getContentAsString();

        JsonNode json = objectMapper.readTree(body);
        Jwt jwt = jwtDecoder.decode(json.get("access_token").asText());

        assertThat(jwt.getSubject()).isEqualTo("reporting-service");
        assertThat(jwt.getClaimAsStringList("scope")).containsExactly("orders.read");
        assertThat(jwt.getIssuer()).hasToString("http://auth.test");
        assertThat(jwt.getExpiresAt()).isBefore(Instant.now().plusSeconds(301));
    }

    @Test
    void wrongClientSecretIsRejected() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("reporting-service", "wrong"))
                        .param("grant_type", "client_credentials"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void scopeNotGrantedToClientIsRejected() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("reporting-service", "test-secret"))
                        .param("grant_type", "client_credentials")
                        .param("scope", "orders.write"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_scope"));
    }

    @Test
    void publishesOpenIdDiscoveryDocument() throws Exception {
        mvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("http://auth.test"))
                .andExpect(jsonPath("$.jwks_uri").value("http://auth.test/oauth2/jwks"));
    }

    @Test
    void registrationEnforcesPasswordPolicyAndUniqueUsernames() throws Exception {
        mvc.perform(post("/api/v1/users").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"priya\",\"password\":\"short\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Password does not meet policy"));

        mvc.perform(post("/api/v1/users").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"priya\",\"password\":\"correct horse battery staple\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.roles[0]").value("USER"));

        mvc.perform(post("/api/v1/users").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"PRIYA\",\"password\":\"another long passphrase\"}"))
                .andExpect(status().isConflict());
    }

    @Test
    void accountIsLockedAfterFiveFailedLogins() throws Exception {
        mvc.perform(post("/api/v1/users").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"mallory-target\",\"password\":\"a very long secret phrase\"}"))
                .andExpect(status().isCreated());

        mvc.perform(formLogin().user("mallory-target").password("a very long secret phrase"))
                .andExpect(authenticated());

        for (int i = 0; i < 5; i++) {
            mvc.perform(formLogin().user("mallory-target").password("guess-" + i))
                    .andExpect(unauthenticated());
        }

        // even the right password is refused while the account is locked
        mvc.perform(formLogin().user("mallory-target").password("a very long secret phrase"))
                .andExpect(unauthenticated());
        assertThat(users.findByUsernameIgnoreCase("mallory-target").orElseThrow().isLocked(Instant.now()))
                .isTrue();
    }

    @Test
    void auditTrailIsAdminOnly() throws Exception {
        mvc.perform(get("/api/v1/audit").with(user("someone").roles("USER")))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/v1/audit").with(user("admin").roles("USER", "ADMIN")))
                .andExpect(status().isOk());
    }

    @Test
    void adminIsSeededOnStartup() {
        assertThat(users.findByUsernameIgnoreCase("admin")).isPresent()
                .get().extracting(u -> List.copyOf(u.getRoles()).size()).isEqualTo(2);
    }
}
