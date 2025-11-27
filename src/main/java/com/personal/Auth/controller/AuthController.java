package com.personal.Auth.controller;


import com.personal.Auth.entity.User;
import com.personal.Auth.repository.AuthService;
import com.personal.Auth.repository.UserRepository;
import com.personal.Auth.service.UserService;
import com.personal.Auth.util.CookieUtil;
import com.personal.Auth.util.JwtUtil;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserService userService;
    private final AuthService authService;
    private final UserRepository userRepository;
    private final JwtUtil jwtUtil;
    private final CookieUtil cookieUtil;

    @PostMapping("/register")
    public User register(@RequestBody RegisterRequest request) {
        return userService.registerUser(
                request.getEmail(),
                request.getPassword(),
                Set.of("USER")
        );
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req) throws Exception {
        Map<String, String> tokens = authService.login(req.getEmail(), req.getPassword());
        return ResponseEntity.ok(tokens);
    }

//    @PostMapping("/login")
//    public ResponseEntity<?> login(@RequestParam String email,
//                                   @RequestParam String password,
//                                   HttpServletResponse response) {
//
//        User user = userRepository.findByEmail(email)
//                .orElse(null);
//
//        if (user == null || !user.getPassword().equals(password)) {
//            return ResponseEntity.status(401).body("Invalid credentials");
//        }
//
//        String accessToken = jwtUtil.generateAccessToken(email);
//        String refreshToken = jwtUtil.generateRefreshToken(email);
//
//        // Set cookies
//        response.addCookie(cookieUtil.createHttpOnlyCookie("ACCESS_TOKEN", accessToken, 60 * 15));
//        response.addCookie(cookieUtil.createHttpOnlyCookie("REFRESH_TOKEN", refreshToken, 60 * 60 * 24 * 7));
//
//        return ResponseEntity.ok("Logged in");
//    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody RefreshRequest req) throws Exception {
        Map<String, String> tokens = authService.refresh(req.getRefreshToken());
        return ResponseEntity.ok(tokens);
    }

    @GetMapping("/refresh")
    public ResponseEntity<?> refresh(HttpServletRequest request,
                                     HttpServletResponse response) {
        Cookie[] cookies = request.getCookies();

        if (cookies == null) {
            return ResponseEntity.status(401).body("No cookies present");
        }

        String refreshToken = null;

        for (Cookie cookie : cookies) {
            if (cookie.getName().equals("REFRESH_TOKEN")) {
                refreshToken = cookie.getValue();
            }
        }

        if (refreshToken == null || !jwtUtil.isTokenValid(refreshToken)) {
            return ResponseEntity.status(401).body("Invalid refresh token");
        }

        String username = jwtUtil.extractUsername(refreshToken);

        String newAccess = jwtUtil.generateAccessToken(username);
        String newRefresh = jwtUtil.generateRefreshToken(username);

        response.addCookie(cookieUtil.createHttpOnlyCookie("ACCESS_TOKEN", newAccess, 60 * 15));
        response.addCookie(cookieUtil.createHttpOnlyCookie("REFRESH_TOKEN", newRefresh, 60 * 60 * 24 * 7));

        return ResponseEntity.ok("Tokens refreshed");
    }

//    @PostMapping("/logout")
//    public ResponseEntity<?> logout(@RequestBody RefreshRequest req) {
//        authService.logout(req.getRefreshToken());
//        return ResponseEntity.noContent().build();
//    }
@PostMapping("/logout")
public ResponseEntity<?> logout(HttpServletResponse response) {
    response.addCookie(cookieUtil.clearCookie("ACCESS_TOKEN"));
    response.addCookie(cookieUtil.clearCookie("REFRESH_TOKEN"));
    return ResponseEntity.ok("Logged out");
}


    @Data
    public static class RegisterRequest {
        private String email;
        private String password;
    }

    @Data
    public static class LoginRequest {
        private String email;
        private String password;
    }


    @Data
    public static class RefreshRequest {
        private String refreshToken;
    }
}
