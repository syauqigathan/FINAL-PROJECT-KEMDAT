// Claims and LoadKeys are PROVIDED. GenerateToken and ValidateToken are YOURS (task A3).
package auth

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"os"
	"time"

	"onprem_release/internal/model"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	UserID   int    `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

var (
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
)

func LoadKeys(privPath, pubPath string) error {
	privPEM, err := os.ReadFile(privPath)
	if err != nil {
		return err
	}
	privateKey, err = jwt.ParseRSAPrivateKeyFromPEM(privPEM)
	if err != nil {
		return err
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		return err
	}
	publicKey, err = jwt.ParseRSAPublicKeyFromPEM(pubPEM)
	return err
}

// TASK A3 — issue and verify tokens. RS256 ONLY.
//
// GenerateToken signs a token for the user with the PRIVATE key (privateKey, loaded
// by LoadKeys). It must set user_id, username, role, iat and exp (now + ttl).
//
// ValidateToken checks a token string with the PUBLIC key (publicKey) and returns its
// claims. It must reject: a bad signature, an expired token, a malformed token,
// and any token whose signing method is not RS256 (look at jwt.WithValidMethods).
// Think about why the "alg" header must never decide how you verify.
// Test it with: go test ./internal/auth -run Token -v

func GenerateToken(user *model.User, ttl time.Duration) (string, error) {
	if user == nil {
		return "", errors.New("user is required")
	}
	if privateKey == nil {
		return "", errors.New("RSA private key is not loaded")
	}
	now := time.Now()
	claims := Claims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return tok.SignedString(privateKey)
}

func ValidateToken(tokenString string) (*Claims, error) {
	if publicKey == nil {
		return nil, errors.New("RSA public key is not loaded")
	}
	tok, err := jwt.ParseWithClaims(
		tokenString,
		&Claims{},
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			return publicKey, nil
		},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*Claims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid token claims")
	}
	return claims, nil
}
