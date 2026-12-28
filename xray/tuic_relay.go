package xray

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
)

var relaySecret = sync.OnceValue(func() []byte {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	return secret
})

// TUICRelayPassword is the client's password on the relay inbound. Xray tells Trojan users apart by
// password alone, so each email gets its own, derived from a secret that lives in this process.
func TUICRelayPassword(email string) string {
	mac := hmac.New(sha256.New, relaySecret())
	mac.Write([]byte(email))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
