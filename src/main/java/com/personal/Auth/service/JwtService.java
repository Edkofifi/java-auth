
package com.personal.Auth.service;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtService {

    private final KeyPair keyPair;

    @Value("${app.jwt.access-expiry-seconds:900}") // default 15m
    private long accessExpirySeconds;

    public JwtService(KeyPair keyPair) {
        this.keyPair = keyPair;
    }

    public String createAccessToken(String userId, Map<String, Object> claims) throws JOSEException {
        Instant now = Instant.now();

        JWTClaimsSet.Builder cb = new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .subject(userId)
                .issuer("auth-service")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(accessExpirySeconds)));

        claims.forEach(cb::claim);

        SignedJWT signedJWT = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(),
                cb.build()
        );

        RSASSASigner signer = new RSASSASigner((RSAPrivateKey) keyPair.getPrivate());
        signedJWT.sign(signer);
        return signedJWT.serialize();
    }

    public boolean validateToken(String token){
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            JWSVerifier verifier = new RSASSAVerifier((RSAPublicKey) keyPair.getPublic());
            return jwt.verify(verifier) && jwt.getJWTClaimsSet().getExpirationTime().after(new Date());

        } catch (Exception e){
            return false;
        }
    }

    public JWTClaimsSet parseClaims(String token) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        JWSVerifier verifier = new RSASSAVerifier((RSAPublicKey) keyPair.getPublic());
        if (!jwt.verify(verifier)) throw new RuntimeException("Invalid signature");
        return jwt.getJWTClaimsSet();
    }

}
