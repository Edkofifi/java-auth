package com.personal.Auth.repository;


import com.personal.Auth.entity.RefreshToken;
import com.personal.Auth.entity.User;
import com.personal.Auth.service.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    // refresh token expiry in seconds (30 days default)
    private final long refreshExpirySeconds = 60L * 60 * 24 * 30;

    public Map<String, String> login(String email, String password) throws Exception {
        User user = userRepository.findByEmail(email)
                .orElseThrow( () -> new RuntimeException("Invalid credentials"));


        if (!passwordEncoder.matches(password, user.getPassword())){
            throw new RuntimeException("Invalid credentials");
        }

        // claims for access token
        Map<String, Object> claims = Map.of("roles", user.getRoles());

        String accessToken = jwtService.createAccessToken(user.getId().toString(), claims);
        String refreshToken = UUID.randomUUID().toString();


        RefreshToken rt = RefreshToken.builder()
                .token(refreshToken)
                .userId(user.getId().toString())
                .expiresAt(Instant.now().plusSeconds(refreshExpirySeconds))
                .revoked(false)
                .createdAt(Instant.now())
                .lastUsedAt(Instant.now())
                .build();

        refreshTokenRepository.save(rt);

        return Map.of("accesssToken", accessToken, "refreshToken", refreshToken);
    }

    public Map<String, String> refresh(String refreshToken) throws Exception {
        RefreshToken rt = refreshTokenRepository.findByToken(refreshToken)
                .orElseThrow(() -> new RuntimeException("Invalid refresh token"));

        if (rt.isRevoked() || rt.getExpiresAt().isBefore(Instant.now())) {
            throw new RuntimeException("Refresh token invalid or expired");
        }

        // rotate: revoke old and create new
        rt.setRevoked(true);
        refreshTokenRepository.save(rt);

        // create new refresh token
        String newRefreshToken = UUID.randomUUID().toString();
        RefreshToken newRt = RefreshToken.builder()
                .token(newRefreshToken)
                .userId(rt.getUserId())
                .expiresAt(Instant.now().plusSeconds(refreshExpirySeconds))
                .revoked(false)
                .createdAt(Instant.now())
                .lastUsedAt(Instant.now())
                .build();
        refreshTokenRepository.save(newRt);

        // create new access token
        User user = userRepository.findById(UUID.fromString(rt.getUserId()))
                .orElseThrow(() -> new RuntimeException("User not found"));

        Map<String, Object> claims = Map.of("roles", user.getRoles());
        String newAccess = jwtService.createAccessToken(user.getId().toString(), claims);

        return Map.of("accessToken", newAccess, "refreshToken", newRefreshToken);
    }

    public void logout(String refreshToken) {
        refreshTokenRepository.findByToken(refreshToken).ifPresent(rt -> {
            rt.setRevoked(true);
            refreshTokenRepository.save(rt);
        });
    }

}
