package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// JWT：原程序用 golang-jwt（CyyCMZvW），这里等价的 HS256 实现（标准库，无外部依赖）。
// 载荷字段沿用源码里能看到的 User（token_type/jti/user_id/role_id/username）。
type tokenClaims struct {
	TokenType string `json:"token_type,omitempty"`
	UserID    string `json:"user_id"`
	RoleID    string `json:"role_id"`
	UserName  string `json:"username"`
	Exp       int64  `json:"exp"`
	Iat       int64  `json:"iat"`
	JTI       string `json:"jti,omitempty"`
}

var jwtSecret []byte

func initAuth(cfg *Config) {
	if cfg.WebJWTSecret != "" {
		jwtSecret = []byte(cfg.WebJWTSecret)
		return
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	jwtSecret = b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signToken(username string, ttl time.Duration) (string, error) {
	hdr := b64([]byte(`{"alg":"HS256","typ":"JWT"}`))
	now := time.Now()
	claims := tokenClaims{
		TokenType: "jwt", // 130 原版 JWT 载荷：{"token_type":"jwt","user_id":"1","role_id":"1","username":...,"exp":..,"iat":..}
		UserID:    "1",
		RoleID:    "1",
		UserName:  username,
		Exp:       now.Add(ttl).Unix(),
		Iat:       now.Unix(),
	}
	pl, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := hdr + "." + b64(pl)
	mac := hmac.New(sha256.New, jwtSecret)
	mac.Write([]byte(body))
	return body + "." + b64(mac.Sum(nil)), nil
}

var errBadToken = errors.New("invalid token")

func parseToken(tok string) (*tokenClaims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errBadToken
	}
	mac := hmac.New(sha256.New, jwtSecret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errBadToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errBadToken
	}
	var c tokenClaims
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errBadToken
	}
	if c.Exp != 0 && time.Now().Unix() > c.Exp {
		return nil, errors.New("token expired")
	}
	return &c, nil
}

// bearerFromHeader 兼容 "Bearer <jwt>" 与裸 token 两种写法。
func bearerFromHeader(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return h
}

// constantTimeEqual 对应原程序 memequal 比较（Login 里的 sub_4035c0）。
func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
