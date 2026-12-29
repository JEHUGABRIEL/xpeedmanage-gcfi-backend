package com.gcfi.hotspot.auth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;

import jakarta.validation.Validator;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.UriComponentsBuilder;

@Service
class AuthService {

    static final Duration SESSION_LIFETIME = Duration.ofHours(8);
    private static final Duration INVITATION_LIFETIME = Duration.ofHours(24);
    private static final Duration LOCKOUT = Duration.ofMinutes(15);
    private static final int MAX_FAILURES = 5;
    private static final String TOKEN_FORMAT = "[A-Za-z0-9_-]{43}";

    private final JdbcClient db;
    private final Validator validator;
    private final String invitationPage;
    private final SecureRandom random = new SecureRandom();
    private final BCryptPasswordEncoder passwords = new BCryptPasswordEncoder(12);
    private final String dummyHash = passwords.encode(newToken());

    AuthService(JdbcClient db, Validator validator,
            @Value("${gcfi.auth.invitation-url:}") String invitationPage) {
        this.db = db;
        this.validator = validator;
        this.invitationPage = invitationPage;
    }

    @Transactional
    public void bootstrap(String companyCode, String companyName, String email, String name, CharSequence password) {
        var input = new BootstrapInput(normalize(companyCode), companyName.strip(), normalize(email), name.strip());
        if (!validator.validate(input).isEmpty()) {
            throw new AuthFailure(HttpStatus.UNPROCESSABLE_ENTITY, "Les renseignements du propriétaire sont invalides.");
        }
        validatePassword(password);

        UUID companyId = UUID.randomUUID();
        int created = db.sql("""
                INSERT INTO companies (id, code, name) VALUES (?, ?, ?)
                ON CONFLICT (code) DO NOTHING
                """).params(companyId, input.companyCode(), input.companyName()).update();
        if (created == 0) {
            throw new AuthFailure(HttpStatus.CONFLICT, "Cette entreprise a déjà été initialisée.");
        }
        AccountView owner = insertAccount(companyId, input.email(), input.name(), Role.OWNER, password);
        audit(companyId, owner.id(), "OWNER_BOOTSTRAPPED", owner.id());
    }

    @Transactional
    public InvitationLink invite(String sessionToken, String email, Role role) {
        SessionAccount owner = activeSession(sessionToken);
        if (owner.role() != Role.OWNER) {
            throw new AuthFailure(HttpStatus.FORBIDDEN, "Seul un propriétaire peut créer une invitation.");
        }
        URI page = invitationPage();
        String normalizedEmail = normalize(email);
        if (db.sql("SELECT EXISTS (SELECT 1 FROM accounts WHERE company_id = ? AND email = ?)")
                .params(owner.companyId(), normalizedEmail).query(Boolean.class).single()) {
            throw new AuthFailure(HttpStatus.CONFLICT, "Ce compte existe déjà dans cette entreprise.");
        }

        String token = newToken();
        UUID id = UUID.randomUUID();
        OffsetDateTime expiresAt = now().plus(INVITATION_LIFETIME);
        db.sql("""
                INSERT INTO auth_invitations (id, company_id, created_by, email, role, token_hash, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """).params(id, owner.companyId(), owner.accountId(), normalizedEmail, role.name(),
                        digest(token), expiresAt).update();
        audit(owner.companyId(), owner.accountId(), "INVITATION_CREATED", id);
        String link = UriComponentsBuilder.fromUri(page).replaceQueryParam("entreprise", owner.companyCode())
                .fragment("token=" + token).build(true).toUriString();
        return new InvitationLink(link, expiresAt);
    }

    @Transactional
    public WorkspaceSession register(String token, String name, String password) {
        validatePassword(password);
        var invitation = db.sql("""
                SELECT i.id, i.company_id, i.email, i.role, c.code AS company_code
                FROM auth_invitations i JOIN companies c ON c.id = i.company_id
                WHERE i.token_hash = ? AND i.used_at IS NULL AND i.expires_at > CURRENT_TIMESTAMP
                FOR UPDATE OF i
                """).param(validTokenDigest(token, "L’invitation est invalide ou expirée."))
                .query(Invitation.class).optional().orElseThrow(AuthService::invalidInvitation);

        AccountView account = insertAccount(invitation.companyId(), invitation.email(), name.strip(),
                invitation.role(), password);
        db.sql("UPDATE auth_invitations SET used_at = CURRENT_TIMESTAMP WHERE company_id = ? AND id = ?")
                .params(invitation.companyId(), invitation.id()).update();
        audit(invitation.companyId(), account.id(), "ACCOUNT_REGISTERED", account.id());
        return new WorkspaceSession(invitation.companyCode(), startSession(account));
    }

    @Transactional(noRollbackFor = BadLogin.class)
    public Login login(String companyCode, String email, String password) {
        if (!validPasswordSize(password)) {
            throw new BadLogin();
        }
        var account = db.sql("""
                SELECT a.id, a.company_id, a.email, a.display_name, a.role, a.active, a.password_hash,
                       a.failed_attempts, a.locked_until
                FROM accounts a JOIN companies c ON c.id = a.company_id
                WHERE c.code = ? AND a.email = ?
                FOR UPDATE OF a
                """).params(normalize(companyCode), normalize(email)).query(LoginAccount.class).optional();
        OffsetDateTime current = now();
        if (account.isEmpty() || !account.get().active()) {
            passwords.matches(password, dummyHash);
            throw new BadLogin();
        }
        LoginAccount user = account.get();
        if (user.lockedUntil() != null && user.lockedUntil().isAfter(current)) {
            throw new BadLogin();
        }
        if (!passwords.matches(password, user.passwordHash())) {
            recordBadLogin(user, current);
            throw new BadLogin();
        }
        db.sql("UPDATE accounts SET failed_attempts = 0, locked_until = NULL WHERE company_id = ? AND id = ?")
                .params(user.companyId(), user.id()).update();

        return startSession(new AccountView(user.id(), user.companyId(), user.email(), user.displayName(), user.role()));
    }

    Login startSession(AccountView account) {
        String token = newToken();
        UUID id = UUID.randomUUID();
        OffsetDateTime expiresAt = now().plus(SESSION_LIFETIME);
        db.sql("""
                INSERT INTO auth_sessions (id, company_id, account_id, token_hash, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """).params(id, account.companyId(), account.id(), digest(token), expiresAt).update();
        audit(account.companyId(), account.id(), "LOGIN_SUCCEEDED", id);
        return new Login(account, token, expiresAt);
    }

    @Transactional
    public AccountView currentAccount(String token, String companyCode) {
        SessionAccount session = activeSession(token);
        if (companyCode != null && !session.companyCode().equals(normalize(companyCode))) {
            throw new AuthFailure(HttpStatus.UNAUTHORIZED, "La session ne correspond pas à cet espace.");
        }
        return new AccountView(session.accountId(), session.companyId(), session.email(), session.displayName(),
                session.role());
    }

    @Transactional
    public void logout(String token) {
        SessionAccount session = activeSession(token);
        db.sql("UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE company_id = ? AND id = ?")
                .params(session.companyId(), session.id()).update();
        audit(session.companyId(), session.accountId(), "SESSION_REVOKED", session.id());
    }

    AccountView insertAccount(UUID companyId, String email, String name, Role role, CharSequence password) {
        return insertAccountWithHash(companyId, email, name, role, hashPassword(password));
    }

    AccountView insertAccountWithHash(UUID companyId, String email, String name, Role role, String passwordHash) {
        UUID id = UUID.randomUUID();
        int inserted = db.sql("""
                INSERT INTO accounts (id, company_id, email, display_name, role, password_hash)
                VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (company_id, email) DO NOTHING
                """).params(id, companyId, email, name, role.name(), passwordHash).update();
        if (inserted == 0) {
            throw new AuthFailure(HttpStatus.CONFLICT, "Ce compte existe déjà dans cette entreprise.");
        }
        return new AccountView(id, companyId, email, name, role);
    }

    private SessionAccount activeSession(String token) {
        return db.sql("""
                SELECT s.id, a.company_id, a.id AS account_id, a.email, a.display_name, a.role, c.code AS company_code
                FROM auth_sessions s
                JOIN accounts a ON a.company_id = s.company_id AND a.id = s.account_id
                JOIN companies c ON c.id = a.company_id
                WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > CURRENT_TIMESTAMP AND a.active
                FOR UPDATE OF s
                """).param(validTokenDigest(token, "La session est invalide ou expirée."))
                .query(SessionAccount.class).optional()
                .orElseThrow(() -> new AuthFailure(HttpStatus.UNAUTHORIZED, "La session est invalide ou expirée."));
    }

    private void recordBadLogin(LoginAccount user, OffsetDateTime current) {
        int attempts = user.lockedUntil() == null ? user.failedAttempts() + 1 : 1;
        if (attempts == MAX_FAILURES) {
            db.sql("UPDATE accounts SET failed_attempts = ?, locked_until = ? WHERE company_id = ? AND id = ?")
                    .params(attempts, current.plus(LOCKOUT), user.companyId(), user.id()).update();
        } else {
            db.sql("UPDATE accounts SET failed_attempts = ?, locked_until = NULL WHERE company_id = ? AND id = ?")
                    .params(attempts, user.companyId(), user.id()).update();
        }
        audit(user.companyId(), user.id(), "LOGIN_FAILED", user.id());
    }

    void audit(UUID companyId, UUID accountId, String action, UUID targetId) {
        db.sql("INSERT INTO audit_logs (company_id, account_id, action, target_id) VALUES (?, ?, ?, ?)")
                .params(companyId, accountId, action, targetId).update();
    }

    private URI invitationPage() {
        try {
            URI uri = URI.create(invitationPage);
            if ("https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null
                    && uri.getUserInfo() == null && uri.getFragment() == null) {
                return uri;
            }
        } catch (IllegalArgumentException ignored) {
            // The public error omits configuration values.
        }
        throw new AuthFailure(HttpStatus.INTERNAL_SERVER_ERROR, "L’adresse du panel pour les invitations est indisponible.");
    }

    String newToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String validTokenDigest(String token, String message) {
        if (token == null || !token.matches(TOKEN_FORMAT)) {
            throw new AuthFailure(HttpStatus.UNAUTHORIZED, message);
        }
        return digest(token);
    }

    static String digest(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible", e);
        }
    }

    private static AuthFailure invalidInvitation() {
        return new AuthFailure(HttpStatus.UNAUTHORIZED, "L’invitation est invalide ou expirée.");
    }

    private static boolean validPasswordSize(CharSequence password) {
        return password.length() <= 72 && StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(password)).remaining() <= 72;
    }

    private static void validatePassword(CharSequence password) {
        if (Character.codePointCount(password, 0, password.length()) < 15 || !validPasswordSize(password)) {
            throw new AuthFailure(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Le mot de passe doit contenir au moins 15 caractères et au plus 72 octets UTF-8.");
        }
    }

    String hashPassword(CharSequence password) {
        validatePassword(password);
        return passwords.encode(password);
    }

    static String normalize(String input) {
        return input.strip().toLowerCase(Locale.ROOT);
    }

    private static OffsetDateTime now() {
        return OffsetDateTime.now(ZoneOffset.UTC);
    }

    enum Role { OWNER, MANAGER, CASHIER, RESELLER }

    record AccountView(UUID id, UUID companyId, String email, String displayName, Role role) {}
    record InvitationLink(String link, OffsetDateTime expiresAt) {}
    record Login(AccountView account, String token, OffsetDateTime expiresAt) {}
    record WorkspaceSession(String companyCode, Login login) {}

    private record BootstrapInput(
            @NotBlank @Pattern(regexp = "[a-z0-9][a-z0-9-]{0,62}") String companyCode,
            @NotBlank @Size(max = 160) String companyName,
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(max = 120) String name) {}
    private record Invitation(UUID id, UUID companyId, String email, Role role, String companyCode) {}
    private record LoginAccount(UUID id, UUID companyId, String email, String displayName, Role role, boolean active,
                                String passwordHash, int failedAttempts, OffsetDateTime lockedUntil) {}
    private record SessionAccount(UUID id, UUID companyId, UUID accountId, String email, String displayName,
                                  Role role, String companyCode) {}

    static class AuthFailure extends RuntimeException {
        final HttpStatus status;

        AuthFailure(HttpStatus status, String message) {
            super(message);
            this.status = status;
        }
    }

    static final class BadLogin extends AuthFailure {
        BadLogin() {
            super(HttpStatus.UNAUTHORIZED, "Les identifiants sont invalides.");
        }
    }
}
