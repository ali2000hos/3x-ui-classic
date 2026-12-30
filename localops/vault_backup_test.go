//go:build cgo

package localops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestVaultBackupRestore(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "cores")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	secret := rand.Text()
	route := `{"Provider":"custom","Method":"socks5","Account":"work","Server":"ams","Country":"NL","City":"Amsterdam"}`
	profile := fmt.Sprintf(`{"server":"proxy.example:1080","username":"fixture","password":%q}`, secret)
	state := []coremgr.Instance{{Name: "ams", Kind: coremgr.VPN, Version: "1.14.12", Port: 23211, Options: map[string]string{"provider": "custom", "method": "socks5", "profile": profile, "account": "work", "country": "NL", "city": "Amsterdam"}}}
	b, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(root, "instances.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := coremgr.New(root)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	keyPath := filepath.Join(root, "provider.key")
	key, err := os.ReadFile(keyPath)
	if err != nil || len(key) != 32 {
		t.Fatal("missing vault key")
	}
	if err = database.InitDB(filepath.Join(dir, "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	if err = database.GetDB().Create(&model.Inbound{Tag: "restore", Port: 15122, VPNProfile: route}).Error; err != nil {
		t.Fatal(err)
	}
	db, err := database.Snapshot()
	database.CloseDB()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	plan := BackupPlan{IncludeCores: true, Keep: 1}
	for _, encrypted := range []bool{false, true} {
		plan.Encrypted = encrypted
		if encrypted {
			plan.Recipient = identity.Recipient().String()
		}
		var out bytes.Buffer
		if err = archive(&out, dir, plan, db, time.Now()); err != nil {
			t.Fatal(err)
		}
		var stream io.Reader = &out
		if encrypted {
			if bytes.Contains(out.Bytes(), key) {
				t.Fatal("plaintext key in encrypted archive")
			}
			stream, err = age.Decrypt(stream, identity)
			if err != nil {
				t.Fatal(err)
			}
		}
		z, err := gzip.NewReader(stream)
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(z)
		restore := t.TempDir()
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil || !filepath.IsLocal(hdr.Name) || hdr.Mode != 0600 {
				t.Fatal("invalid archive entry")
			}
			raw, err := io.ReadAll(tr)
			if err != nil || bytes.Contains(raw, []byte(secret)) {
				t.Fatal("secret in archive entry")
			}
			dest := filepath.Join(restore, hdr.Name)
			if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(dest, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = io.Copy(io.Discard, z); err != nil {
			t.Fatal(err)
		}
		z.Close()
		dst := filepath.Join(restore, "x-ui.db")
		if err = database.ValidateSQLiteDB(dst); err != nil {
			t.Fatal(err)
		}
		if err = database.InitDB(dst); err != nil {
			t.Fatal(err)
		}
		var saved model.Inbound
		err = database.GetDB().Where("tag=?", "restore").First(&saved).Error
		database.CloseDB()
		if err != nil || saved.VPNProfile != route {
			t.Fatal("missing restored route")
		}
		loaded, err := coremgr.New(filepath.Join(restore, "cores"))
		if err != nil {
			t.Fatal(err)
		}
		if loaded.ValidateVPNRoute(saved.VPNProfile) != nil || len(loaded.Snapshot().Instances) != 1 {
			t.Fatal("failed to restore account binding")
		}
		loaded.Close()
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err = archive(io.Discard, dir, plan, db, time.Now()); err == nil {
		t.Fatal("missing key not detected")
	}
}
