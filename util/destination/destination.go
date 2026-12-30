// Package destination gives one client several ways out of the server. For every exit the
// admin ticks, the core gets a hidden user next to the client's own: same inbound, its own
// credential, and an email that routing rules recognise. Everything the core reports about
// it belongs to the client.
package destination

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
)

const idLength = 8

// mark separates the client from the exit. New clients cannot have a slash in their name,
// and names from before that rule do not end in this and eight hex digits.
const mark = "/~"

// Users matches the email of every destination user in a routing rule.
const Users = `regexp:` + mark + `[0-9a-f]{8}$`

// ID is the id of an exit that has none of its own: made from the tag of its outbound or
// balancer, so nothing needs to be stored.
func ID(tag string) string {
	sum := sha256.Sum256([]byte("exit " + tag))
	return hex.EncodeToString(sum[:])[:idLength]
}

func ValidID(id string) bool {
	return len(id) == idLength && strings.Trim(id, "0123456789abcdef") == ""
}

// seen holds every id the core may have users for. It only grows, so removing a client
// also finds users of an exit that is gone or no longer ticked.
var seen sync.Map

// Seen lists the ids Email was called with since the start of the panel.
func Seen() (ids []string) {
	seen.Range(func(id, _ any) bool {
		ids = append(ids, id.(string))
		return true
	})
	return ids
}

// Email is the name of the destination user in the core.
func Email(client, id string) string {
	seen.Store(id, true)
	return client + mark + id
}

// Split returns the client behind an email the core reports, and the exit, empty for the
// client's own user. Only ids in use count.
func Split(email string) (client, id string) {
	if i := strings.LastIndex(email, mark); i > 0 {
		id := email[i+len(mark):]
		if _, known := seen.Load(id); known {
			return email[:i], id
		}
	}
	return email, ""
}

// ready is set while the running core has the rules for destination users. Without them
// such a user would leave through the default outbound, so none is added before.
var ready atomic.Bool

func SetReady(on bool) { ready.Store(on) }
func Ready() bool      { return ready.Load() }

// Rule matches the destination users of one exit in a routing rule.
func Rule(id string) string { return "regexp:" + mark + id + "$" }

// OfClient matches all destination users of one client in a routing rule.
func OfClient(client string) string { return "regexp:^" + regexp.QuoteMeta(client) + mark }

// credential is the field that proves who a client is, per protocol.
var credential = map[string]string{"vless": "id", "vmess": "id", "trojan": "password", "hysteria": "auth", "hysteria2": "auth", "shadowsocks": "password"}

// Supported tells whether clients of a protocol can have destinations.
func Supported(protocol string) bool { return credential[protocol] != "" }

// Secret derives the credential of a destination user from the client's own, so a new
// credential for the client also ends its destination links. It is empty for a client that
// cannot have any: Shadowsocks before its 2022 edition has no keys to tell users apart.
func Secret(protocol, own, id string) string {
	mac := hmac.New(sha256.New, []byte(own))
	mac.Write([]byte("destination " + id))
	sum := mac.Sum(nil)
	if protocol == "shadowsocks" {
		key, err := base64.StdEncoding.DecodeString(own)
		if err != nil || len(key) != 16 && len(key) != 32 {
			return ""
		}
		return base64.StdEncoding.EncodeToString(sum[:len(key)])
	}
	if credential[protocol] != "id" {
		return hex.EncodeToString(sum[:16])
	}
	var u uuid.UUID
	copy(u[:], sum)
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	return u.String()
}

// IDs reads the ticks of a client from its JSON value.
func IDs(value any) (ids []string) {
	switch list := value.(type) {
	case []string:
		for _, id := range list {
			if ValidID(id) {
				ids = append(ids, id)
			}
		}
	case []any:
		for _, item := range list {
			if id, _ := item.(string); ValidID(id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// Variants returns the destination users of a client in the shape of its JSON settings.
// A client that carries a reverse tunnel has none.
func Variants(protocol string, client map[string]any) (out []map[string]any) {
	field := credential[protocol]
	own, _ := client[field].(string)
	email, _ := client["email"].(string)
	if own == "" || email == "" || client["reverse"] != nil {
		return nil
	}
	for _, id := range IDs(client["exits"]) {
		secret := Secret(protocol, own, id)
		if secret == "" {
			return nil
		}
		variant := maps.Clone(client)
		delete(variant, "exits")
		variant["email"], variant[field] = Email(email, id), secret
		out = append(out, variant)
	}
	return out
}
