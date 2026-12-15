package com.gateway.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;
import java.util.List;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Value("${application.security.jwt.secret-key}")
    private String secret;

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .authorizeExchange(exchanges -> exchanges
                        .pathMatchers(HttpMethod.OPTIONS).permitAll()
                        .pathMatchers(
                                "/v3/api-docs/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/webjars/**",
                                "/api/v2/maintenance/v3/api-docs/**",
                                "/api/v2/maintenance/v3/api-docs",
                                "/api/v2/maintenance/swagger-ui/**",
                                "/api/v2/maintenance/swagger-ui.html"
                        ).permitAll()

                        // --- 2. AUTENTICACIÓN Y AUTH ---
                        .pathMatchers("/api/auth/login", "/api/auth/register", "/api/auth/refresh", "/api/auth/revoke").permitAll()
                        .pathMatchers("/api/auth/me").authenticated()

                        // --- 3. RECURSOS Y UPLOADS PÚBLICOS ---
                        .pathMatchers(
                                "/api/v1/assignment/**",
                                "/api/v1/assignments",
                                "/api/v1/job/**",
                                "/api/v1/employee",
                                "/api/v1/checklist/**",
                                "/api/v1/equipment/**",
                                "/api/v1/equipments",
                                "/api/v1/photo/**",
                                "/api/v1/issues/**",
                                "/api/v1/issue/**",
                                "/uploads/signatures/**",
                                "/uploads/delay-log/signatures/**"
                        ).permitAll()
                        .pathMatchers(HttpMethod.POST, "/api/v1/issue-reports", "/api/v1/issue-reports/**").permitAll()

                        .pathMatchers(HttpMethod.POST, "/api/v2/maintenance/checklist").permitAll()
                        .pathMatchers(HttpMethod.GET, "/api/v2/maintenance/checklist/template/**").permitAll()

                        // --- 3b. JOB MANAGEMENT PÚBLICO ---
                        .pathMatchers(
                                "/api/v2/job-management/schedules",
                                "/api/v2/job-management/absences",
                                "/api/v2/job-management/published-days"
                        ).permitAll()

                        // --- 4. RUTAS PROTEGIDAS GENERALES ---
                        .pathMatchers("/api/v1/**").authenticated()
                        .pathMatchers("/api/v2/**").authenticated()
                        .anyExchange().authenticated()
                )
                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(Customizer.withDefaults())
                )
                .build();
    }

    @Bean
    public ReactiveJwtDecoder jwtDecoder() {
        byte[] keyBytes = Base64.getDecoder().decode(secret);
        SecretKey key = new SecretKeySpec(keyBytes, "HmacSHA256");
        return NimbusReactiveJwtDecoder.withSecretKey(key).build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();

        config.setAllowedOriginPatterns(List.of(
                "https://hm-brandt.github.io",
                "https://ckarlosdev.github.io",
                "http://localhost:5173",
                "https://oleo-soft.com"
        ));

        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-Requested-With", "Accept"));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

}

