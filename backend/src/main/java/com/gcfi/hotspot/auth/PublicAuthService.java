package com.gcfi.hotspot.auth;

import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.gcfi.hotspot.auth.AuthService.AuthFailure;

import static com.gcfi.hotspot.auth.AuthService.digest;
import static com.gcfi.hotspot.auth.AuthService.normalize;
import static com.gcfi.hotspot.auth.AuthService.validTokenDigest;

@Service
class PublicAuthService {

    private static final String INVALID_LINK = "Ce lien est invalide ou expiré.";
    private final JdbcClient db;
    private final AuthService auth;
    private final AuthMail mail;

    PublicAuthService(JdbcClient db, AuthService auth, AuthMail mail) {
        this.db = db;
        this.auth = auth;
        this.mail = mail;
    }

    @Transactional
    public void requestSignup(String address) {
        mail.requireConfigured();
        String email = normalize(address);
        String token = auth.newToken();
        int issued = db.sql("""
                INSERT INTO auth_signup_links (email, token_hash, expires_at)
                VALUES (?, ?, CURRENT_TIMESTAMP + INTERVAL '24 hours')
                ON CONFLICT (email) DO UPDATE SET token_hash = EXCLUDED.token_hash,
                    issued_at = CURRENT_TIMESTAMP, expires_at = EXCLUDED.expires_at
                WHERE auth_signup_links.used_at IS NULL
                    AND auth_signup_links.issued_at <= CURRENT_TIMESTAMP - INTERVAL '5 minutes'
                """).params(email, digest(token)).update();
        if (issued != 0) {
            mail.enqueue(email, "Confirmez votre inscription GCFI WiFi Zone",
                    "Ouvrez ce lien pour vérifier votre adresse et créer votre espace. Il expire dans 24 heures.\n\n"
                            + mail.panelLink("#activate=" + token));
        }
    }

    @Transactional
    public String finishSignup(String token, String companyName, String name, String password) {
        mail.requireConfigured();
        String email = db.sql("""
                SELECT email FROM auth_signup_links
                WHERE token_hash = ? AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                FOR UPDATE
                """).param(validTokenDigest(token, INVALID_LINK)).query(String.class)
                .optional().orElseThrow(PublicAuthService::invalidLink);

        UUID companyId = UUID.randomUUID();
        String companyCode = "espace-" + companyId;
        db.sql("INSERT INTO companies (id, code, name) VALUES (?, ?, ?)")
                .params(companyId, companyCode, companyName.strip()).update();
        var owner = auth.insertAccount(companyId, email, name.strip(), AuthService.Role.OWNER, password);
        db.sql("UPDATE auth_signup_links SET used_at = CURRENT_TIMESTAMP, company_id = ? WHERE email = ?")
                .params(companyId, email).update();
        auth.audit(companyId, owner.id(), "PUBLIC_ACCOUNT_REGISTERED", owner.id());
        mail.enqueue(email, "Votre espace GCFI WiFi Zone est prêt",
                "Conservez ce lien pour vous connecter à votre espace.\n\n" + mail.panelLink("?entreprise=" + companyCode));
        return companyCode;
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
    public void resetPassword(String token, String password) {
        var account = db.sql("""
                UPDATE auth_reset_links SET used_at = CURRENT_TIMESTAMP
                WHERE token_hash = ? AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                RETURNING company_id, account_id
                """).param(validTokenDigest(token, INVALID_LINK)).query(AccountKey.class)
                .optional().orElseThrow(PublicAuthService::invalidLink);
        int changed = db.sql("""
                UPDATE accounts SET password_hash = ?, failed_attempts = 0, locked_until = NULL
                WHERE company_id = ? AND id = ? AND active
                """).params(auth.hashPassword(password), account.companyId(), account.accountId()).update();
        if (changed != 1) {
            throw invalidLink();
        }
        db.sql("""
                UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP
                WHERE company_id = ? AND account_id = ? AND revoked_at IS NULL
                """).params(account.companyId(), account.accountId()).update();
        auth.audit(account.companyId(), account.accountId(), "PASSWORD_RESET", account.accountId());
    }

    private static AuthFailure invalidLink() {
        return new AuthFailure(HttpStatus.UNAUTHORIZED, INVALID_LINK);
    }

    private record AccountKey(UUID companyId, UUID accountId) {}
}
