package com.gcfi.hotspot.auth;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Map;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.gcfi.hotspot.auth.AuthService.AccountView;
import com.gcfi.hotspot.auth.AuthService.AuthFailure;
import com.gcfi.hotspot.auth.AuthService.InvitationLink;
import com.gcfi.hotspot.auth.AuthService.Role;

@RestController
@RequestMapping(path = "/api/v1/auth", produces = MediaType.APPLICATION_JSON_VALUE)
class AuthController {

    private static final String SESSION_COOKIE = "__Host-gcfi_session";
    private static final String REQUEST_HEADER = "X-GCFI-Request";
    private final AuthService auth;

    AuthController(AuthService auth) {
        this.auth = auth;
    }

    @PostMapping(path = "/invitations", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<InvitationLink> invite(
            @RequestHeader(name = REQUEST_HEADER, required = false) String requestMarker,
            @CookieValue(name = SESSION_COOKIE, required = false) String session,
            @Valid @RequestBody InvitationRequest request) {
        requireRequestMarker(requestMarker);
        return noCache(HttpStatus.CREATED).body(auth.invite(session, request.email(), request.role()));
    }

    @PostMapping(path = "/register", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<AccountView> register(
            @RequestHeader(name = REQUEST_HEADER, required = false) String requestMarker,
            @Valid @RequestBody RegisterRequest request) {
        requireRequestMarker(requestMarker);
        return noCache(HttpStatus.CREATED).body(auth.register(request.token(), request.name(), request.password()));
    }

    @PostMapping(path = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SessionView> login(
            @RequestHeader(name = REQUEST_HEADER, required = false) String requestMarker,
            @Valid @RequestBody LoginRequest request) {
        requireRequestMarker(requestMarker);
        var login = auth.login(request.companyCode(), request.email(), request.password());
        return noCache(HttpStatus.OK)
                .header(HttpHeaders.SET_COOKIE, cookie(login.token(), AuthService.SESSION_LIFETIME))
                .body(new SessionView(login.account(), login.expiresAt()));
    }

    @GetMapping("/session")
    ResponseEntity<AccountView> session(@CookieValue(name = SESSION_COOKIE, required = false) String session) {
        return noCache(HttpStatus.OK).body(auth.currentAccount(session));
    }

    @PostMapping("/logout")
    ResponseEntity<Map<String, String>> logout(
            @RequestHeader(name = REQUEST_HEADER, required = false) String requestMarker,
            @CookieValue(name = SESSION_COOKIE, required = false) String session) {
        requireRequestMarker(requestMarker);
        auth.logout(session);
        return noCache(HttpStatus.OK).header(HttpHeaders.SET_COOKIE, cookie("", Duration.ZERO))
                .body(Map.of("message", "Session révoquée."));
    }

    @ExceptionHandler(AuthFailure.class)
    ResponseEntity<Map<String, String>> authError(AuthFailure error) {
        return noCache(error.status).body(Map.of("error", error.getMessage()));
    }

    @ExceptionHandler({
            MethodArgumentNotValidException.class, HttpMessageNotReadableException.class,
            HttpMediaTypeNotSupportedException.class
    })
    ResponseEntity<Map<String, String>> invalidRequest() {
        return noCache(HttpStatus.UNPROCESSABLE_ENTITY).body(Map.of("error", "La requête est invalide."));
    }

    private static void requireRequestMarker(String marker) {
        // A browser cannot send this custom header cross-origin without a successful CORS preflight.
        if (!"1".equals(marker)) {
            throw new AuthFailure(HttpStatus.FORBIDDEN, "La requête doit provenir du panel.");
        }
    }

    private static ResponseEntity.BodyBuilder noCache(HttpStatus status) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore());
    }

    private static String cookie(String value, Duration lifetime) {
        return ResponseCookie.from(SESSION_COOKIE, value).path("/").maxAge(lifetime)
                .secure(true).httpOnly(true).sameSite("Strict").build().toString();
    }

    record InvitationRequest(@NotBlank @Email @Size(max = 254) String email, @NotNull Role role) {}
    record RegisterRequest(@NotBlank @Size(max = 43) String token, @NotBlank @Size(max = 120) String name,
                           @NotNull @Size(max = 72) String password) {}
    record LoginRequest(@NotBlank @Pattern(regexp = "[A-Za-z0-9][A-Za-z0-9-]{0,62}") String companyCode,
                        @NotBlank @Email @Size(max = 254) String email, @NotNull @Size(max = 72) String password) {}
    record SessionView(AccountView account, OffsetDateTime expiresAt) {}
}
