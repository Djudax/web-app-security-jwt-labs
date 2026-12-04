package ua.labs.jwt.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import ua.labs.jwt.audit.AuditService;
import ua.labs.jwt.audit.AuditType;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {
    private final JwtService jwtService;
    private final AuditService audit;

    public JwtAuthFilter(JwtService jwtService, AuditService audit) {
        this.jwtService = jwtService;
        this.audit = audit;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String header = req.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            try {
                Claims claims = jwtService.parse(header.substring(7));
                @SuppressWarnings("unchecked")
                List<String> auths = claims.get("authorities", List.class);
                var authorities = auths.stream().map(SimpleGrantedAuthority::new).toList();
                var auth = new UsernamePasswordAuthenticationToken(claims.getSubject(), null, authorities);
                auth.setDetails(claims.getId());
                SecurityContextHolder.getContext().setAuthentication(auth);
            } catch (JwtException | IllegalArgumentException e) {
                audit.record(AuditType.TOKEN_INVALID, null, req, "Invalid JWT: " + e.getClass().getSimpleName());
            }
        }
        chain.doFilter(req, res);
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && !(auth instanceof org.springframework.security.authentication.AnonymousAuthenticationToken) && res.getStatus() < 400 && req.getRequestURI().startsWith("/api/")) {
            audit.record(AuditType.ACCESS_GRANTED, auth.getName(), req, "HTTP " + res.getStatus());
        }
    }
}
