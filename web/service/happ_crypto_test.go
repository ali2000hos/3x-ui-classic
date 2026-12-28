package service

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// Happ's private key is not available, so the layout is read back with a key of our own.
func TestHappCrypt5Layout(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	source := "https://sub.example/s/abc?x=1"
	link, err := encryptHappSource(source, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte(strings.TrimPrefix(link, "happ://crypt5/"))
	for i := 0; i+3 < len(frame); i += 4 {
		frame[i], frame[i+2] = frame[i+2], frame[i]
		frame[i+1], frame[i+3] = frame[i+3], frame[i+1]
	}
	text := string(frame)
	marker, body := text[:4]+text[len(text)-4:], text[4:len(text)-4]
	nonce, salt, rest := body[:12], body[14:22], body[22:]
	length, rest, ok := strings.Cut(rest, "V")
	n, err := strconv.Atoi(length)
	if marker != happCrypt5Marker || !ok || err != nil {
		t.Fatal("bad frame", marker, length)
	}
	decode := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	//lint:ignore SA1019 Happ apps read this link format with PKCS#1 v1.5 only
	wrapped, err := rsa.DecryptPKCS1v15(nil, key, decode(rest[n:]))
	if err != nil {
		t.Fatal(err)
	}
	sessionKey := decode(string(swapHappPairs(wrapped)))
	for i := range sessionKey {
		sessionKey[i] ^= salt[i%8]
	}
	aead, err := chacha20poly1305.New(sessionKey)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, []byte(nonce), decode(rest[:n]), nil)
	if err != nil || string(decode(string(swapHappPairs(plain)))) != source {
		t.Fatal(err, string(plain))
	}

	if _, err := EncryptHappLink(source); err != nil {
		t.Fatal("the built-in key is refused:", err)
	}
	for _, bad := range []string{"", "ftp://a", "https://u:p@a", "/sub/x", "https://a/\n"} {
		if _, err := EncryptHappLink(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}
