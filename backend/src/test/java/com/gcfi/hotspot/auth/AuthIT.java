package com.gcfi.hotspot.auth;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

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
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"gcfi.auth.invitation-url=https://panel.example.test/inscription", "gcfi.panel.company-code=gcfi",
                "gcfi.auth.public-url=https://panel.example.test/panel/index.html",
                "gcfi.auth.mail.from=recette@example.test",
                "gcfi.auth.signup-secret=dGVzdC1maXh0dXJlLWtleS0zMi1ieXRlcy1mb3Itb3RwLXRlc3Q"})
class AuthIT {

    @Container
    @ServiceConnection
    static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17");

    @Container
    static final GenericContainer<?> mail = new GenericContainer<>("axllent/mailpit:v1.27")
            .withExposedPorts(1025, 8025);

    @DynamicPropertySource
    static void mailProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.mail.host", mail::getHost);
        registry.add("spring.mail.port", () -> mail.getMappedPort(1025));
    }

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
        assertThat(link.getQuery()).isEqualTo("entreprise=gcfi");
        String token = link.getFragment().substring("token=".length());

        Map<String, String> registration = Map.of("token", token, "name", "Caissier", "password", PASSWORD);
        try (var callers = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = callers.submit(() -> post("/register", registration, null, true));
            var second = callers.submit(() -> post("/register", registration, null, true));
            var firstAttempt = first.get(20, TimeUnit.SECONDS);
            var secondAttempt = second.get(20, TimeUnit.SECONDS);
            assertThat(java.util.List.of(firstAttempt.getStatusCode(), secondAttempt.getStatusCode()))
                    .containsExactlyInAnyOrder(HttpStatus.CREATED, HttpStatus.UNAUTHORIZED);
            var registered = firstAttempt.getStatusCode().equals(HttpStatus.CREATED) ? firstAttempt : secondAttempt;
            assertThat(registered.getBody().path("companyCode").asText()).isEqualTo("gcfi");
            assertThat(registered.getBody().path("email").asText()).isEqualTo("cashier@example.test");
            assertThat(getSession(activationSessionCookie(registered)).getBody().path("role").asText()).isEqualTo("CASHIER");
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
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM audit_logs l JOIN companies c ON c.id = l.company_id
                WHERE l.action = 'LOGIN_FAILED' AND c.code = 'expiry'
                """, Long.class)).isEqualTo(5);
        jdbc.update("UPDATE accounts SET locked_until = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE email = ?",
                "expiry@example.test");
        assertThat(login("expiry", "expiry@example.test", PASSWORD).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void verifiesPublicSignupAndResetsOnlyTheAccountInTheSelectedCompany() throws Exception {
        String email = "inscription@example.test";
        var start = post("/signup", Map.of("email", email, "companyName", "Entreprise inscrite",
                "name", "Nouveau propriétaire", "password", PASSWORD), null, true);
        assertThat(start.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM accounts WHERE email = ?", Long.class, email)).isZero();
        String challenge = start.getBody().path("challengeId").asText();
        String code = emailText(email, "Votre code").lines().filter(line -> line.matches("[0-9]{6}"))
                .findFirst().orElseThrow();

        var wrong = Map.of("challengeId", challenge, "code", code.equals("000000") ? "000001" : "000000");
        assertThat(post("/signup/verify", wrong, null, true).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(jdbc.queryForObject("SELECT failed_attempts FROM auth_signup_links WHERE email = ?", Integer.class,
                email)).isEqualTo(1);

        var signup = Map.of("challengeId", challenge, "code", code);
        var completed = post("/signup/verify", signup, null, true);
        assertThat(completed.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        String company = completed.getBody().path("companyCode").asText();
        assertThat(company).startsWith("espace-");
        String activationCookie = completed.getHeaders().getFirst(HttpHeaders.SET_COOKIE);
        assertThat(activationCookie).startsWith("__Host-gcfi_session=").contains("Secure", "HttpOnly", "SameSite=Strict");
        assertThat(getSession(activationCookie.substring(0, activationCookie.indexOf(';'))).getStatusCode())
                .isEqualTo(HttpStatus.OK);
        assertThat(emailLink(email, "Votre espace").getQuery()).isEqualTo("entreprise=" + company);
        assertThat(post("/signup/verify", signup, null, true).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(jdbc.queryForObject("SELECT password_hash IS NULL FROM auth_signup_links WHERE email = ?",
                Boolean.class, email)).isTrue();

        assertThat(login("gcfi", email, PASSWORD).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        var browserSession = post("/login", Map.of("companyCode", company, "email", email, "password", PASSWORD,
                "rememberMe", false), null, true);
        String browserCookie = sessionCookie(browserSession);
        assertThat(browserSession.getHeaders().getFirst(HttpHeaders.SET_COOKIE)).doesNotContain("Max-Age=");
        var persistentSession = post("/login", Map.of("companyCode", company, "email", email, "password", PASSWORD,
                "rememberMe", true), null, true);
        String persistentCookie = sessionCookie(persistentSession);
        assertThat(persistentSession.getHeaders().getFirst(HttpHeaders.SET_COOKIE)).contains("Max-Age=28800");
        assertThat(getSession(browserCookie).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(http.exchange("/api/v1/auth/session?companyCode=gcfi", HttpMethod.GET,
                new HttpEntity<>(sessionHeaders(browserCookie)), JsonNode.class).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);

        var recovery = post("/password/forgot", Map.of("companyCode", company, "email", email), null, true);
        var unknown = post("/password/forgot", Map.of("companyCode", "gcfi", "email", email), null, true);
        assertThat(recovery.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(recovery.getBody()).isEqualTo(unknown.getBody());
        URI reset = emailLink(email, "Réinitialisez votre mot de passe");
        assertThat(reset.getQuery()).isEqualTo("entreprise=" + company);
        String newPassword = "new-test-fixture-long-password";
        var change = Map.of("token", reset.getFragment().substring("reset=".length()), "password", newPassword);
        var resetComplete = post("/password/reset", change, null, true);
        assertThat(resetComplete.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resetComplete.getBody().path("companyCode").asText()).isEqualTo(company);
        String resetCookie = activationSessionCookie(resetComplete);
        assertThat(http.exchange("/api/v1/auth/session?companyCode=" + company, HttpMethod.GET,
                new HttpEntity<>(sessionHeaders(resetCookie)), JsonNode.class).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(http.exchange("/api/v1/auth/session?companyCode=gcfi", HttpMethod.GET,
                new HttpEntity<>(sessionHeaders(resetCookie)), JsonNode.class).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(post("/password/reset", change, null, true).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(getSession(browserCookie).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(getSession(persistentCookie).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(login(company, email, PASSWORD).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(login(company, email, newPassword).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void changesSignupRecipientAndReissuesTheCodeWithoutLosingTheDraft() throws Exception {
        String original = "original-otp@example.test";
        String corrected = "corrected-otp@example.test";
        var start = post("/signup", Map.of("email", original, "companyName", "Entreprise corrigée",
                "name", "Propriétaire", "password", PASSWORD), null, true);
        assertThat(start.getStatusCode()).isEqualTo(HttpStatus.OK);
        String challenge = start.getBody().path("challengeId").asText();
        String firstCode = signupCodeIn(emailText(original, "Votre code"));

        assertThat(post("/signup/refresh", Map.of("challengeId", challenge), null, true).getStatusCode())
                .isEqualTo(HttpStatus.CONFLICT);
        var change = post("/signup/refresh", Map.of("challengeId", challenge, "email", corrected), null, true);
        assertThat(change.getStatusCode()).isEqualTo(HttpStatus.OK);
        String correctedChallenge = change.getBody().path("challengeId").asText();
        String correctedCode = signupCodeIn(emailText(corrected, "Votre code"));
        assertThat(correctedCode).isNotEqualTo(firstCode);
        assertThat(post("/signup/verify", Map.of("challengeId", challenge, "code", firstCode), null, true)
                .getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        jdbc.update("""
                UPDATE auth_signup_links SET issued_at = CURRENT_TIMESTAMP - INTERVAL '11 minutes',
                    expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute'
                WHERE email = ?
                """, corrected);
        var resend = post("/signup/refresh", Map.of("challengeId", correctedChallenge), null, true);
        assertThat(resend.getStatusCode()).isEqualTo(HttpStatus.OK);
        String nextChallenge = resend.getBody().path("challengeId").asText();
        String nextCode = signupCodeIn(emailText(corrected, "Votre code", text -> !signupCodeIn(text).equals(correctedCode)));
        assertThat(post("/signup/verify", Map.of("challengeId", nextChallenge, "code", correctedCode), null, true)
                .getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        var completed = post("/signup/verify", Map.of("challengeId", nextChallenge, "code", nextCode), null, true);
        assertThat(completed.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        String company = completed.getBody().path("companyCode").asText();
        assertThat(login(company, corrected, PASSWORD).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(jdbc.queryForObject("SELECT name FROM companies WHERE code = ?", String.class, company))
                .isEqualTo("Entreprise corrigée");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM accounts WHERE email = ?", Long.class, original)).isZero();
    }

    @Test
    void opensAWorkspaceSessionWhenAnExistingSignupLinkIsActivated() {
        String email = "ancien-lien@example.test";
        String token = "z".repeat(43);
        jdbc.update("""
                INSERT INTO auth_signup_links (email, token_hash, expires_at)
                VALUES (?, ?, CURRENT_TIMESTAMP + INTERVAL '10 minutes')
                """, email, AuthService.digest(token));
        var registration = Map.of("token", token, "companyName", "Ancien espace", "name", "Propriétaire",
                "password", PASSWORD);

        var activated = post("/signup/complete", registration, null, true);
        assertThat(activated.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        var company = activated.getBody().path("companyCode").asText();
        assertThat(company).startsWith("espace-");
        var cookie = activationSessionCookie(activated);
        assertThat(http.exchange("/api/v1/auth/session?companyCode=" + company, HttpMethod.GET,
                new HttpEntity<>(sessionHeaders(cookie)), JsonNode.class).getBody().path("email").asText())
                .isEqualTo(email);
        assertThat(post("/signup/complete", registration, null, true).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    private static String signupCodeIn(String text) {
        return text.lines().filter(line -> line.matches("[0-9]{6}")).findFirst().orElseThrow();
    }

    private URI emailLink(String email, String subjectStart) throws InterruptedException {
        return emailText(email, subjectStart).lines().filter(line -> line.startsWith("https://"))
                .findFirst().map(URI::create).orElseThrow();
    }

    private String emailText(String email, String subjectStart) throws InterruptedException {
        return emailText(email, subjectStart, text -> true);
    }

    private String emailText(String email, String subjectStart, Predicate<String> matches)
            throws InterruptedException {
        String server = "http://" + mail.getHost() + ":" + mail.getMappedPort(8025);
        for (int attempt = 0; attempt < 60; attempt++) {
            JsonNode inbox = http.getForObject(server + "/api/v1/messages", JsonNode.class);
            for (JsonNode message : inbox.path("messages")) {
                if (message.path("Subject").asText().startsWith(subjectStart)
                        && message.path("To").path(0).path("Address").asText().equals(email)) {
                    JsonNode content = http.getForObject(server + "/api/v1/message/" + message.path("ID").asText(),
                            JsonNode.class);
                    String text = content.path("Text").asText();
                    if (matches.test(text)) {
                        return text;
                    }
                }
            }
            Thread.sleep(100);
        }
        throw new AssertionError("Courriel de recette non reçu");
    }

    private static HttpHeaders sessionHeaders(String cookie) {
        var headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, cookie);
        return headers;
    }

    private ResponseEntity<JsonNode> login(String companyCode, String email, String password) {
        return post("/login", Map.of("companyCode", companyCode, "email", email, "password", password), null, true);
    }

    private static String activationSessionCookie(ResponseEntity<JsonNode> response) {
        String cookie = response.getHeaders().getFirst(HttpHeaders.SET_COOKIE);
        assertThat(cookie).startsWith("__Host-gcfi_session=").contains("Secure", "HttpOnly", "SameSite=Strict")
                .doesNotContain("Max-Age=");
        return cookie.substring(0, cookie.indexOf(';'));
    }

    private static String sessionCookie(ResponseEntity<JsonNode> response) {
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        String cookie = response.getHeaders().getFirst(HttpHeaders.SET_COOKIE);
        assertThat(cookie).startsWith("__Host-gcfi_session=").contains("Secure", "HttpOnly", "SameSite=Strict");
        return cookie.substring(0, cookie.indexOf(';'));
    }

    private ResponseEntity<JsonNode> getSession(String cookie) {
        return http.exchange("/api/v1/auth/session", HttpMethod.GET, new HttpEntity<>(sessionHeaders(cookie)), JsonNode.class);
    }

    private ResponseEntity<JsonNode> post(String path, Map<String, ?> body, String cookie, boolean sendMarker) {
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
