package ua.labs.jwt.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import ua.labs.jwt.audit.AuditService;
import ua.labs.jwt.audit.AuditType;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(); }

    @Bean
    UserDetailsService users(PasswordEncoder enc) {
        return new InMemoryUserDetailsManager(
                User.withUsername("user").password(enc.encode("user123"))
                        .authorities("ROLE_USER", "READ_PROFILE").build(),
                User.withUsername("manager").password(enc.encode("manager123"))
                        .authorities("ROLE_MANAGER", "READ_PROFILE", "READ_REPORTS").build(),
                User.withUsername("admin").password(enc.encode("admin123"))
                        .authorities("ROLE_ADMIN", "READ_PROFILE", "READ_REPORTS", "MANAGE_USERS", "READ_AUDIT").build(),
                User.withUsername("auditor").password(enc.encode("auditor123"))
                        .authorities("ROLE_AUDITOR", "READ_AUDIT").build());
    }

    @Bean
    AuthenticationManager authenticationManager(UserDetailsService uds, PasswordEncoder enc) {
        var provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(uds);
        provider.setPasswordEncoder(enc);
        return new ProviderManager(provider);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, JwtAuthFilter jwtFilter, AuditService audit) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a
                .requestMatchers("/api/auth/**", "/api/public/**", "/error").permitAll()
                .requestMatchers("/api/user/**").hasAuthority("READ_PROFILE")
                .requestMatchers("/api/manager/**").hasAuthority("READ_REPORTS")
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                .requestMatchers(HttpMethod.GET, "/api/audit/me").authenticated()
                .requestMatchers("/api/audit/**").hasAuthority("READ_AUDIT")
                .anyRequest().authenticated())
            .exceptionHandling(e -> e
                .authenticationEntryPoint((req, res, ex) -> {
                    audit.record(AuditType.UNAUTHORIZED, null, req, "No or invalid JWT");
                    res.setStatus(401);
                    res.setContentType("application/json");
                    res.getWriter().write("{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"Valid JWT required\",\"path\":\"" + req.getRequestURI() + "\"}");
                })
                .accessDeniedHandler((req, res, ex) -> {
                    var auth = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
                    audit.record(AuditType.ACCESS_DENIED, auth == null ? null : auth.getName(), req, "Insufficient authority");
                    res.setStatus(403);
                    res.setContentType("application/json");
                    res.getWriter().write("{\"status\":403,\"error\":\"Forbidden\",\"message\":\"Insufficient authority\",\"path\":\"" + req.getRequestURI() + "\"}");
                }))
            .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
