//package com.personal.Auth.service;
//
//public class UserService {
//}


package com.personal.Auth.service;

import com.personal.Auth.entity.User;
import com.personal.Auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Set;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    public User registerUser(String email, String rawPassword, Set<String> roles) {

        if (userRepository.existsByEmail(email)) {
            throw new RuntimeException("User with this email already exists");
        }

        String hashedPassword = passwordEncoder.encode(rawPassword);

        User user = User.builder()
                .email(email)
                .password(hashedPassword)
                .roles(roles)
                .active(true)
                .build();

        return userRepository.save(user);
    }
}



