package com.gcfi.hotspot.auth;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import jakarta.servlet.http.HttpServletRequest;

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
import org.springframework.web.bind.annotation.RequestParam;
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

    private static final Map<String, String> RESET_MESSAGE =
            Map.of("message", "Si un compte actif correspond, un lien est envoyé à cette adresse.");
    private final PublicAuthService publicAuth;
    private final Cache<String, AtomicInteger> mailRequests = Caffeine.newBuilder().maximumSize(10_000)
            .expireAfterWrite(Duration.ofMinutes(15)).build();

    AuthController(AuthService auth, PublicAuthService publicAuth) {
        this.auth = auth;
        this.publicAuth = publicAuth;
    }

    @PostMapping(path = "/signup", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, UUID>> signup(
            @RequestHeader(name = REQUEST_HEADER, required = false) String marker,
            @Valid @RequestBody SignupRequest input, HttpServletRequest request) {
        requireRequestMarker(marker);
        limitMail("signup", request);
        UUID challenge = publicAuth.requestSignup(input.email(), input.companyName(), input.name(), input.password());
        return noCache(HttpStatus.OK).body(Map.of("challengeId", challenge));
    }

    @PostMapping(path = "/signup/refresh", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, UUID>> refreshSignup(
            @RequestHeader(name = REQUEST_HEADER, required = false) String marker,
            @Valid @RequestBody RefreshSignupRequest input, HttpServletRequest request) {
        requireRequestMarker(marker);
        limitMail("signup", request);
        UUID challenge = publicAuth.refreshSignup(input.challengeId(), input.email());
        return noCache(HttpStatus.OK).body(Map.of("challengeId", challenge));
    }

    @PostMapping(path = "/signup/verify", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, String>> verifySignup(
            @RequestHeader(name = REQUEST_HEADER, required = false) String marker,
            @Valid @RequestBody VerifySignupRequest input) {
        requireRequestMarker(marker);
        var signup = publicAuth.verifySignup(input.challengeId(), input.code());
        return noCache(HttpStatus.CREATED)
                .header(HttpHeaders.SET_COOKIE, cookie(signup.login().token(), Duration.ofSeconds(-1)))
                .body(Map.of("companyCode", signup.companyCode()));
    }

    @PostMapping(path = "/signup/complete", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, String>> completeSignup(
            @RequestHeader(name = REQUEST_HEADER, required = false) String marker,
            @Valid @RequestBody CompleteSignupRequest input) {
        requireRequestMarker(marker);
        var signup = publicAuth.finishSignup(input.token(), input.companyName(), input.name(), input.password());
        return noCache(HttpStatus.CREATED)
                .header(HttpHeaders.SET_COOKIE, cookie(signup.login().token(), Duration.ofSeconds(-1)))
                .body(Map.of("companyCode", signup.companyCode()));
    }

    @PostMapping(path = "/password/forgot", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, String>> forgotPassword(
            @RequestHeader(name = REQUEST_HEADER, required = false) String marker,
            @Valid @RequestBody ForgotPasswordRequest input, HttpServletRequest request) {
        requireRequestMarker(marker);
        limitMail("reset", request);
        publicAuth.requestPasswordReset(input.companyCode(), input.email());
        return noCache(HttpStatus.OK).body(RESET_MESSAGE);
    }

    @PostMapping(path = "/password/reset", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, String>> resetPassword(
            @RequestHeader(name = REQUEST_HEADER, required = false) String marker,
            @Valid @RequestBody ResetPasswordRequest input) {
        requireRequestMarker(marker);
        var session = publicAuth.resetPassword(input.token(), input.password());
        return noCache(HttpStatus.OK)
                .header(HttpHeaders.SET_COOKIE, cookie(session.login().token(), Duration.ofSeconds(-1)))
                .body(Map.of("message", "Votre mot de passe a été modifié.", "companyCode", session.companyCode()));
    }

    private void limitMail(String action, HttpServletRequest request) {
        if (mailRequests.get(action + ":" + request.getRemoteAddr(), key -> new AtomicInteger())
                .incrementAndGet() > 12) {
            throw new AuthFailure(HttpStatus.UNPROCESSABLE_ENTITY, "Trop de demandes. Réessayez plus tard.");
        }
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
    ResponseEntity<RegistrationView> register(
            @RequestHeader(name = REQUEST_HEADER, required = false) String requestMarker,
            @Valid @RequestBody RegisterRequest request) {
        requireRequestMarker(requestMarker);
        var registration = auth.register(request.token(), request.name(), request.password());
        var account = registration.login().account();
        return noCache(HttpStatus.CREATED)
                .header(HttpHeaders.SET_COOKIE, cookie(registration.login().token(), Duration.ofSeconds(-1)))
                .body(new RegistrationView(account.id(), account.companyId(), account.email(), account.displayName(),
                        account.role(), registration.companyCode()));
    }

    @PostMapping(path = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SessionView> login(
            @RequestHeader(name = REQUEST_HEADER, required = false) String requestMarker,
            @Valid @RequestBody LoginRequest request) {
        requireRequestMarker(requestMarker);
        var login = auth.login(request.companyCode(), request.email(), request.password());
        return noCache(HttpStatus.OK)
                .header(HttpHeaders.SET_COOKIE, cookie(login.token(), Boolean.FALSE.equals(request.rememberMe())
                        ? Duration.ofSeconds(-1) : AuthService.SESSION_LIFETIME))
                .body(new SessionView(login.account(), login.expiresAt()));
    }

    @GetMapping("/session")
    ResponseEntity<AccountView> session(@CookieValue(name = SESSION_COOKIE, required = false) String session,
            @RequestParam(required = false) String companyCode) {
        return noCache(HttpStatus.OK).body(auth.currentAccount(session, companyCode));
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
                        @NotBlank @Email @Size(max = 254) String email, @NotNull @Size(max = 72) String password,
                        Boolean rememberMe) {}
    record SignupRequest(@NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(max = 160) String companyName, @NotBlank @Size(max = 120) String name,
            @NotNull @Size(max = 72) String password) {}
    record RefreshSignupRequest(@NotNull UUID challengeId, @Email @Size(max = 254) String email) {}
    record VerifySignupRequest(@NotNull UUID challengeId, @NotBlank @Pattern(regexp = "[0-9]{6}") String code) {}
    record CompleteSignupRequest(@NotBlank @Size(max = 43) String token,
            @NotBlank @Size(max = 160) String companyName, @NotBlank @Size(max = 120) String name,
            @NotNull @Size(max = 72) String password) {}
    record ForgotPasswordRequest(@NotBlank @Pattern(regexp = "[A-Za-z0-9][A-Za-z0-9-]{0,62}") String companyCode,
            @NotBlank @Email @Size(max = 254) String email) {}
    record ResetPasswordRequest(@NotBlank @Size(max = 43) String token, @NotNull @Size(max = 72) String password) {}
    record RegistrationView(UUID id, UUID companyId, String email, String displayName, Role role, String companyCode) {}
    record SessionView(AccountView account, OffsetDateTime expiresAt) {}
}
