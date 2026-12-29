package com.gcfi.hotspot.auth;

import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.gcfi.hotspot.auth.AuthService.AccountView;
import com.gcfi.hotspot.auth.AuthService.AuthFailure;
import com.gcfi.hotspot.auth.AuthService.Role;
import com.gcfi.hotspot.auth.AuthService.WorkspaceSession;

import static com.gcfi.hotspot.auth.AuthService.digest;
import static com.gcfi.hotspot.auth.AuthService.normalize;
import static com.gcfi.hotspot.auth.AuthService.validTokenDigest;

@Service
class PublicAuthService {

    private static final String INVALID_LINK = "Ce lien est invalide ou expiré.";
    private final JdbcClient db;
    private final AuthService auth;
    private final AuthMail mail;
    private final SignupCode signupCode;

    PublicAuthService(JdbcClient db, AuthService auth, AuthMail mail, SignupCode signupCode) {
        this.db = db;
        this.auth = auth;
        this.mail = mail;
        this.signupCode = signupCode;
    }

    @Transactional
    public UUID requestSignup(String address, String companyName, String name, String password) {
        mail.requireConfigured();
        String email = normalize(address);
        UUID challengeId = UUID.randomUUID();
        issueSignup(email, challengeId, signupCode.generate(), companyName.strip(), name.strip(),
                auth.hashPassword(password));
        return challengeId;
    }

    @Transactional
    public UUID refreshSignup(UUID challengeId, String address) {
        mail.requireConfigured();
        SignupDraft signup = db.sql("""
                SELECT email, otp_hash, company_name, display_name, password_hash
                FROM auth_signup_links
                WHERE challenge_id = ? AND used_at IS NULL
                    AND issued_at > CURRENT_TIMESTAMP - INTERVAL '30 minutes'
                FOR UPDATE
                """).param(challengeId).query(SignupDraft.class).optional()
                .orElseThrow(() -> new AuthFailure(HttpStatus.UNAUTHORIZED,
                        "Cette demande n’est plus disponible. Recommencez votre inscription."));

        String email = address == null ? signup.email() : normalize(address);
        if (email.isBlank()) {
            throw new AuthFailure(HttpStatus.UNPROCESSABLE_ENTITY, "Saisissez une adresse e-mail valide.");
        }
        boolean changed = !email.equals(signup.email());
        UUID nextChallenge = UUID.randomUUID();
        String code;
        do {
            code = signupCode.generate();
        } while (signupCode.matches(challengeId, code, signup.otpHash()));

        if (!issueSignup(email, nextChallenge, code, signup.companyName(), signup.displayName(), signup.passwordHash())) {
            throw new AuthFailure(HttpStatus.CONFLICT, changed
                    ? "Le code n’a pas pu être envoyé à cette adresse. Vérifiez-la ou réessayez plus tard."
                    : "Patientez une minute entre deux envois de code.");
        }
        if (changed) {
            db.sql("DELETE FROM auth_signup_links WHERE challenge_id = ?").param(challengeId).update();
        }
        return nextChallenge;
    }

    private boolean issueSignup(String email, UUID challengeId, String code, String companyName,
            String name, String passwordHash) {
        String fingerprint = signupCode.fingerprint(challengeId, code);
        int issued = db.sql("""
                INSERT INTO auth_signup_links (email, challenge_id, otp_hash, company_name, display_name,
                    password_hash, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP + INTERVAL '10 minutes')
                ON CONFLICT (email) DO UPDATE SET challenge_id = EXCLUDED.challenge_id,
                    otp_hash = EXCLUDED.otp_hash, company_name = EXCLUDED.company_name,
                    display_name = EXCLUDED.display_name, password_hash = EXCLUDED.password_hash,
                    token_hash = NULL, failed_attempts = 0, issued_at = CURRENT_TIMESTAMP,
                    expires_at = EXCLUDED.expires_at
                WHERE auth_signup_links.used_at IS NULL
                    AND auth_signup_links.issued_at <= CURRENT_TIMESTAMP - INTERVAL '1 minute'
                    AND (auth_signup_links.challenge_id IS NOT NULL
                        OR auth_signup_links.expires_at <= CURRENT_TIMESTAMP)
                """).params(email, challengeId, fingerprint, companyName, name, passwordHash).update();
        if (issued != 0) {
            mail.enqueue(email, "Votre code d’inscription GCFI WiFi Zone",
                    "Saisissez ce code dans la fenêtre où vous avez rempli votre inscription. Il est valable dix minutes."
                            + "\n\n" + code);
        }
        return issued != 0;
    }

    @Transactional(noRollbackFor = InvalidSignupCode.class)
    public WorkspaceSession verifySignup(UUID challengeId, String code) {
        mail.requireConfigured();
        SignupDraft signup = db.sql("""
                SELECT email, otp_hash, company_name, display_name, password_hash
                FROM auth_signup_links
                WHERE challenge_id = ? AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP AND failed_attempts < 5
                FOR UPDATE
                """).param(challengeId).query(SignupDraft.class).optional().orElseThrow(InvalidSignupCode::new);

        if (!signupCode.matches(challengeId, code, signup.otpHash())) {
            db.sql("UPDATE auth_signup_links SET failed_attempts = failed_attempts + 1 WHERE challenge_id = ?")
                    .param(challengeId).update();
            throw new InvalidSignupCode();
        }

        var workspace = createWorkspace(signup.email(), signup.companyName(), signup.displayName(), signup.passwordHash());
        db.sql("""
                UPDATE auth_signup_links SET used_at = CURRENT_TIMESTAMP, company_id = ?,
                    otp_hash = NULL, company_name = NULL, display_name = NULL, password_hash = NULL
                WHERE challenge_id = ?
                """).params(workspace.owner().companyId(), challengeId).update();
        return new WorkspaceSession(workspace.code(), auth.startSession(workspace.owner()));
    }

    @Transactional
    public WorkspaceSession finishSignup(String token, String companyName, String name, String password) {
        mail.requireConfigured();
        String email = db.sql("""
                SELECT email FROM auth_signup_links
                WHERE token_hash = ? AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                FOR UPDATE
                """).param(validTokenDigest(token, INVALID_LINK)).query(String.class)
                .optional().orElseThrow(PublicAuthService::invalidLink);

        var workspace = createWorkspace(email, companyName, name, auth.hashPassword(password));
        db.sql("UPDATE auth_signup_links SET used_at = CURRENT_TIMESTAMP, company_id = ? WHERE email = ?")
                .params(workspace.owner().companyId(), email).update();
        return new WorkspaceSession(workspace.code(), auth.startSession(workspace.owner()));
    }

    private Workspace createWorkspace(String email, String companyName, String name, String passwordHash) {
        UUID companyId = UUID.randomUUID();
        String companyCode = "espace-" + companyId;
        db.sql("INSERT INTO companies (id, code, name) VALUES (?, ?, ?)")
                .params(companyId, companyCode, companyName.strip()).update();
        var owner = auth.insertAccountWithHash(companyId, email, name.strip(), AuthService.Role.OWNER, passwordHash);
        auth.audit(companyId, owner.id(), "PUBLIC_ACCOUNT_REGISTERED", owner.id());
        mail.enqueue(email, "Votre espace GCFI WiFi Zone est prêt",
                "Conservez ce lien pour vous connecter à votre espace.\n\n" + mail.panelLink("?entreprise=" + companyCode));
        return new Workspace(companyCode, owner);
    }

    @Transactional
    public void requestPasswordReset(String companyCode, String address) {
        mail.requireConfigured();
        String email = normalize(address);
        String company = normalize(companyCode);
        String token = auth.newToken();
        var issued = db.sql("""
                INSERT INTO auth_reset_links (company_id, account_id, token_hash, expires_at)
                SELECT a.company_id, a.id, ?, CURRENT_TIMESTAMP + INTERVAL '30 minutes'
                FROM accounts a JOIN companies c ON c.id = a.company_id
                WHERE c.code = ? AND a.email = ? AND a.active
                ON CONFLICT (company_id, account_id) DO UPDATE SET token_hash = EXCLUDED.token_hash,
                    issued_at = CURRENT_TIMESTAMP, expires_at = EXCLUDED.expires_at, used_at = NULL
                WHERE auth_reset_links.issued_at <= CURRENT_TIMESTAMP - INTERVAL '5 minutes'
                RETURNING company_id, account_id
                """).params(digest(token), company, email).query(AccountKey.class).optional();

        issued.ifPresent(account -> {
            auth.audit(account.companyId(), account.accountId(), "PASSWORD_RESET_REQUESTED", account.accountId());
            mail.enqueue(email, "Réinitialisez votre mot de passe GCFI WiFi Zone",
                    "Ouvrez ce lien pour choisir un nouveau mot de passe. Il expire dans 30 minutes.\n\n"
                            + mail.panelLink("?entreprise=" + company + "#reset=" + token));
        });
    }

    @Transactional
    public WorkspaceSession resetPassword(String token, String password) {
        var account = db.sql("""
                UPDATE auth_reset_links SET used_at = CURRENT_TIMESTAMP
                WHERE token_hash = ? AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                RETURNING company_id, account_id
                """).param(validTokenDigest(token, INVALID_LINK)).query(AccountKey.class)
                .optional().orElseThrow(PublicAuthService::invalidLink);
        var changed = db.sql("""
                UPDATE accounts a SET password_hash = ?, failed_attempts = 0, locked_until = NULL
                FROM companies c
                WHERE c.id = a.company_id AND a.company_id = ? AND a.id = ? AND a.active
                RETURNING a.id, a.company_id, a.email, a.display_name, a.role, c.code AS company_code
                """).params(auth.hashPassword(password), account.companyId(), account.accountId())
                .query(ResetAccount.class).optional().orElseThrow(PublicAuthService::invalidLink);
        db.sql("""
                UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP
                WHERE company_id = ? AND account_id = ? AND revoked_at IS NULL
                """).params(account.companyId(), account.accountId()).update();
        auth.audit(account.companyId(), account.accountId(), "PASSWORD_RESET", account.accountId());
        var view = new AccountView(changed.id(), changed.companyId(), changed.email(), changed.displayName(), changed.role());
        return new WorkspaceSession(changed.companyCode(), auth.startSession(view));
    }

    private static AuthFailure invalidLink() {
        return new AuthFailure(HttpStatus.UNAUTHORIZED, INVALID_LINK);
    }

    private record Workspace(String code, AuthService.AccountView owner) {}
    private record SignupDraft(String email, String otpHash, String companyName, String displayName, String passwordHash) {}

    private static final class InvalidSignupCode extends AuthFailure {
        InvalidSignupCode() {
            super(HttpStatus.UNAUTHORIZED, "Ce code est invalide ou expiré. Vérifiez-le ou recommencez votre inscription.");
        }
    }

    private record AccountKey(UUID companyId, UUID accountId) {}
    private record ResetAccount(UUID id, UUID companyId, String email, String displayName, Role role, String companyCode) {}
}
