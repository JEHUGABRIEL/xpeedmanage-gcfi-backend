package com.gcfi.hotspot.auth;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import com.gcfi.hotspot.auth.AuthService.AuthFailure;

@Component
class SignupCode {

    private final SecureRandom random = new SecureRandom();
    private final SecretKeySpec key;

    SignupCode(@Value("${gcfi.auth.signup-secret:}") String secret) {
        if (secret.isBlank()) {
            key = null;
        } else {
            byte[] decoded = Base64.getUrlDecoder().decode(secret.strip());
            if (decoded.length < 32) {
                throw new IllegalArgumentException("Le secret des codes d’inscription doit compter au moins 32 octets.");
            }
            key = new SecretKeySpec(decoded, "HmacSHA256");
        }
    }

    String generate() {
        return String.format(Locale.ROOT, "%06d", random.nextInt(1_000_000));
    }

    String fingerprint(UUID challengeId, String code) {
        if (key == null) {
            throw new AuthFailure(HttpStatus.INTERNAL_SERVER_ERROR, "L’inscription est temporairement indisponible.");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal((challengeId + ":" + code).getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Authentification des codes indisponible.", e);
        }
    }

    boolean matches(UUID challengeId, String code, String fingerprint) {
        return MessageDigest.isEqual(fingerprint(challengeId, code).getBytes(StandardCharsets.US_ASCII),
                fingerprint.getBytes(StandardCharsets.US_ASCII));
    }
}
