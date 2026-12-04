package ua.labs.jwt.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;
import ua.labs.jwt.audit.AuditService;
import ua.labs.jwt.audit.AuditType;
import ua.labs.jwt.security.JwtService;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AuthenticationManager authManager;
    private final JwtService jwtService;
    private final AuditService audit;

    public AuthController(AuthenticationManager authManager, JwtService jwtService, AuditService audit) {
        this.authManager = authManager;
        this.jwtService = jwtService;
        this.audit = audit;
    }

    public record LoginRequest(String username, String password) {}

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest body, HttpServletRequest req) {
        try {
            var auth = authManager.authenticate(new UsernamePasswordAuthenticationToken(body.username(), body.password()));
            var user = (UserDetails) auth.getPrincipal();
            String token = jwtService.generate(user);
            audit.record(AuditType.LOGIN_SUCCESS, user.getUsername(), req, "JWT issued");
            return ResponseEntity.ok(Map.of(
                    "tokenType", "Bearer",
                    "accessToken", token,
                    "expiresInMs", jwtService.getExpirationMs(),
                    "authorities", user.getAuthorities().stream().map(a -> a.getAuthority()).toList()));
        } catch (AuthenticationException e) {
            audit.record(AuditType.LOGIN_FAILURE, body.username(), req, "Bad credentials");
            return ResponseEntity.status(401).body(Map.of("status", 401, "error", "Unauthorized", "message", "Bad credentials"));
        }
    }
}
