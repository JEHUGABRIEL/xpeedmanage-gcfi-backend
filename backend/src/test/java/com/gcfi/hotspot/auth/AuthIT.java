package com.gcfi.hotspot.auth;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"gcfi.auth.invitation-url=https://panel.example.test/inscription", "gcfi.panel.company-code=gcfi"})
class AuthIT {

    @Container
    @ServiceConnection
    static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17");

    private static final String PASSWORD = "test-fixture-long-password";

    @Autowired
    private AuthService auth;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private TestRestTemplate http;

    @Test
    void bootstrapsAnOwnerThenRegistersAndSignsOutAnInvitedCashier() throws Exception {
        var settings = http.getForEntity("/panel/settings", JsonNode.class);
        assertThat(settings.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(settings.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(settings.getBody().path("companyCode").asText()).isEqualTo("gcfi");

        auth.bootstrap("gcfi", "GCFI", "owner@example.test", "Propriétaire", PASSWORD);
        assertThatThrownBy(() -> auth.bootstrap("gcfi", "GCFI", "other@example.test", "Autre", PASSWORD))
                .isInstanceOf(AuthService.AuthFailure.class);
        auth.bootstrap("other", "Autre entreprise", "owner@example.test", "Propriétaire", PASSWORD);

        assertThat(post("/login", Map.of("companyCode", "gcfi", "email", "owner@example.test",
                "password", PASSWORD), null, false).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        var ownerLogin = login("gcfi", "owner@example.test", PASSWORD);
        String ownerCookie = sessionCookie(ownerLogin);
        String companyId = ownerLogin.getBody().path("account").path("companyId").asText();
        assertThat(ownerLogin.getBody().path("account").path("role").asText()).isEqualTo("OWNER");
        assertThat(login("other", "owner@example.test", PASSWORD).getBody().path("account").path("companyId").asText())
                .isNotEqualTo(companyId);

        var invitation = post("/invitations", Map.of("email", "cashier@example.test", "role", "CASHIER"),
                ownerCookie, true);
        assertThat(invitation.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        URI link = URI.create(invitation.getBody().path("link").asText());
        assertThat(link.getHost()).isEqualTo("panel.example.test");
        assertThat(link.getQuery()).isNull();
        String token = link.getFragment().substring("token=".length());

        Map<String, String> registration = Map.of("token", token, "name", "Caissier", "password", PASSWORD);
        try (var callers = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = callers.submit(() -> post("/register", registration, null, true));
            var second = callers.submit(() -> post("/register", registration, null, true));
            assertThat(java.util.List.of(first.get(20, TimeUnit.SECONDS).getStatusCode(),
                    second.get(20, TimeUnit.SECONDS).getStatusCode()))
                    .containsExactlyInAnyOrder(HttpStatus.CREATED, HttpStatus.UNAUTHORIZED);
        }
        assertThat(login("other", "cashier@example.test", PASSWORD).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        var cashierLogin = login("gcfi", "cashier@example.test", PASSWORD);
        String cashierCookie = sessionCookie(cashierLogin);
        assertThat(cashierLogin.getBody().path("account").path("companyId").asText()).isEqualTo(companyId);
        assertThat(getSession(cashierCookie).getBody().path("role").asText()).isEqualTo("CASHIER");
        assertThat(post("/invitations", Map.of("email", "denied@example.test", "role", "OWNER"),
                cashierCookie, true).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        var logout = post("/logout", null, cashierCookie, true);
        assertThat(logout.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(logout.getHeaders().getFirst(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");
        assertThat(getSession(cashierCookie).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(jdbc.queryForObject("SELECT password_hash FROM accounts WHERE email = 'cashier@example.test'",
                String.class)).startsWith("$2").isNotEqualTo(PASSWORD);
        assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE company_id = CAST(? AS uuid)",
                String.class, companyId)).contains("OWNER_BOOTSTRAPPED", "INVITATION_CREATED",
                        "ACCOUNT_REGISTERED", "LOGIN_SUCCEEDED", "SESSION_REVOKED");
    }

    @Test
    void rejectsExpiredInvitationsSessionsAndRepeatedInvalidLogins() {
        auth.bootstrap("expiry", "Expirations", "expiry@example.test", "Propriétaire", PASSWORD);
        String cookie = sessionCookie(login("expiry", "expiry@example.test", PASSWORD));
        var invitation = post("/invitations", Map.of("email", "expired@example.test", "role", "MANAGER"), cookie, true);
        assertThat(invitation.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        String token = URI.create(invitation.getBody().path("link").asText()).getFragment().substring("token=".length());
        jdbc.update("UPDATE auth_invitations SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE email = ?",
                "expired@example.test");
        jdbc.update("""
                UPDATE auth_sessions SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 second'
                WHERE company_id = (SELECT id FROM companies WHERE code = 'expiry')
                """);

        assertThat(post("/register", Map.of("token", token, "name", "Test", "password", PASSWORD),
                null, true).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(getSession(cookie).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        for (int attempt = 0; attempt < 5; attempt++) {
            assertThat(login("expiry", "expiry@example.test", "incorrect").getStatusCode())
                    .isEqualTo(HttpStatus.UNAUTHORIZED);
        }
        assertThat(login("expiry", "expiry@example.test", PASSWORD).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'LOGIN_FAILED'",
                Long.class)).isEqualTo(5);
        jdbc.update("UPDATE accounts SET locked_until = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE email = ?",
                "expiry@example.test");
        assertThat(login("expiry", "expiry@example.test", PASSWORD).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    private ResponseEntity<JsonNode> login(String companyCode, String email, String password) {
        return post("/login", Map.of("companyCode", companyCode, "email", email, "password", password), null, true);
    }

    private static String sessionCookie(ResponseEntity<JsonNode> response) {
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        String cookie = response.getHeaders().getFirst(HttpHeaders.SET_COOKIE);
        assertThat(cookie).startsWith("__Host-gcfi_session=").contains("Secure", "HttpOnly", "SameSite=Strict");
        return cookie.substring(0, cookie.indexOf(';'));
    }

    private ResponseEntity<JsonNode> getSession(String cookie) {
        var headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, cookie);
        return http.exchange("/api/v1/auth/session", HttpMethod.GET, new HttpEntity<>(headers), JsonNode.class);
    }

    private ResponseEntity<JsonNode> post(String path, Map<String, String> body, String cookie, boolean sendMarker) {
        var headers = new HttpHeaders();
        if (sendMarker) {
            headers.set("X-GCFI-Request", "1");
        }
        if (cookie != null) {
            headers.set(HttpHeaders.COOKIE, cookie);
        }
        return http.postForEntity("/api/v1/auth" + path, new HttpEntity<>(body, headers), JsonNode.class);
    }
}
