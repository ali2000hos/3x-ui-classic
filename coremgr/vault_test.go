package coremgr

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestVaultMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "instances.json")
	key := filepath.Join(dir, providerKey)
	secret := rand.Text()
	i := Instance{Kind: VPN, Name: "test", Version: "1.14.12", Port: 27018, Options: map[string]string{"provider": "custom", "method": "socks5", "account": "work", "profile": fmt.Sprintf(`{"server":"proxy.example:1080","username":"login","password":%q}`, secret)}}
	old, _ := json.Marshal([]Instance{i})
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	check := func(m *Manager) {
		if !reflect.DeepEqual(i, m.instances[i.Name]) {
			t.Fatal("lost options")
		}
		data, _ := json.Marshal(m.Snapshot())
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("secret in snapshot")
		}
	}
	check(m)
	state, _ := os.ReadFile(path)
	if !bytes.Contains(state, []byte(vaultField)) || bytes.Contains(state, []byte(secret)) || bytes.Contains(state, []byte("profile")) {
		t.Fatal("plaintext profile persisted")
	}
	keyData, err := readPrivate(key, 32)
	if err != nil || len(keyData) != 32 {
		t.Fatal("private key missing")
	}
	restored, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(restored)
	restored.Close()
	if err = m.persist(i, false); err != nil {
		t.Fatal(err)
	}
	fresh, _ := os.ReadFile(path)
	if bytes.Equal(state, fresh) {
		t.Fatal("reused ciphertext")
	}
	bad := func() {
		before, _ := os.ReadFile(path)
		if _, e := New(dir); e == nil || strings.Contains(e.Error(), secret) {
			t.Fatal("invalid encrypted state accepted or disclosed")
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("damaged state modified")
		}
	}
	if err = os.WriteFile(path, bytes.Replace(fresh, []byte(`"test"`), []byte(`"other"`), 1), 0600); err != nil {
		t.Fatal(err)
	}
	bad()
	if err = os.WriteFile(path, fresh, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	bad()
	os.Chmod(key, 0600)
	os.WriteFile(key, make([]byte, 32), 0600)
	bad()
	if err = m.persist(i, false); err == nil {
		t.Fatal("allowed key replacement")
	}
	os.Remove(key)
	bad()
	if err = m.persist(i, false); err == nil {
		t.Fatal("regenerated missing key")
	}
	if err = os.Symlink(path, key); err != nil {
		t.Fatal(err)
	}
	bad()
	os.Remove(key)
	os.WriteFile(key, keyData, 0600)
	restored, err = New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	check(restored)
}

func TestVaultFirefoxRotation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Arman requires tmpfs on Linux")
	}
	dir := t.TempDir()
	i := firefoxTestProfile()
	dataDir := filepath.Join(dir, "data", i.Name)
	if _, err := prepareFirefox(i, dataDir, ""); err != nil {
		t.Fatal(err)
	}
	state, _ := json.Marshal([]Instance{i})
	if err := os.WriteFile(filepath.Join(dir, "instances.json"), state, 0600); err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC().Truncate(time.Second)
	token := firefoxTokens{Access: rand.Text(), Refresh: rand.Text(), Obtained: issued, Expires: 3600}
	save := func(d string) {
		account := filepath.Join(d, armanDir)
		data, _ := json.Marshal(token)
		if _, err := dnsPrivateFile(account, "credentials.json", data); err != nil {
			t.Fatal(err)
		}
		meta := fmt.Sprintf(`{"id":"000000000001","email":%q,"usage":{"limit_bytes":1200,"remaining_bytes":800,"checked_at":%q}}`, token.Refresh, issued.Format(time.RFC3339))
		if _, err := dnsPrivateFile(account, "account.json", []byte(meta)); err != nil {
			t.Fatal(err)
		}
	}
	save(dataDir)
	m, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err = os.Stat(filepath.Join(dataDir, "arman")); !os.IsNotExist(err) {
		t.Fatal("plaintext account retained")
	}
	check := func(m *Manager) {
		state := m.Snapshot().Instances[0]
		if state.FirefoxExpires != issued.Unix()+3600 || state.FirefoxUsage == nil || state.FirefoxUsage.Remaining != 800 {
			t.Fatal("missing quota or expiry")
		}
		raw, _ := json.Marshal(state)
		box, e := os.ReadFile(filepath.Join(dataDir, "arman.vault"))
		if e != nil || bytes.Contains(raw, []byte(token.Refresh)) || bytes.Contains(box, []byte(token.Refresh)) {
			t.Fatal("missing checkpoint or credential disclosure")
		}
		current, e := m.firefoxCurrent(i)
		if e != nil || !bytes.Contains(current.Profile, []byte(token.Refresh)) {
			t.Fatal("lost rotated token")
		}
	}
	check(m)
	spec, err := m.launchFirefox(i, dataDir, m.jobs[i.Name])
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Dir(spec.Args[len(spec.Args)-1])
	if info, e := os.Stat(filepath.Join(runtimeDir, "arman", "logs")); e != nil || !info.Mode().IsRegular() {
		t.Fatal("daily logs would use RAM")
	}
	token.Refresh = rand.Text()
	save(runtimeDir)
	spec.cleanup()
	if _, err = os.Stat(runtimeDir); !os.IsNotExist(err) {
		t.Fatal("workspace not removed")
	}
	// Simulate a crash after the credentials were checkpointed and removed.
	accountDir := filepath.Join(dataDir, armanDir)
	if err = os.MkdirAll(accountDir, 0700); err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(accountDir, "account.json")
	if err = os.WriteFile(meta, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(accountDir, "preserve")
	if err = os.WriteFile(unrelated, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	check(r)
	if _, err = os.Stat(meta); !os.IsNotExist(err) {
		t.Fatal("interrupted cleanup not resumed")
	}
	if _, err = os.Stat(unrelated); err != nil {
		t.Fatal("unrelated file lost")
	}
	replacement := firefoxTestProfile()
	current, err := r.firefoxCurrent(replacement)
	if err != nil || bytes.Contains(current.Profile, []byte(token.Refresh)) {
		t.Fatal("reused another session")
	}
}

func TestVaultAetherIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires tmpfs")
	}
	root := t.TempDir()
	i := Instance{Kind: "aether", Name: "warp", Version: "v2.5.0", Port: 24000, Options: map[string]string{"mode": "wireguard"}}
	dir := filepath.Join(root, "data", i.Name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	state, _ := json.Marshal([]Instance{i})
	if err := os.WriteFile(filepath.Join(root, "instances.json"), state, 0600); err != nil {
		t.Fatal(err)
	}
	original := []byte(rand.Text())
	for _, name := range aetherIDs {
		if err := os.WriteFile(filepath.Join(dir, name), original, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range aetherLast {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("peer = 'old'"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	c := m.jobs[i.Name]
	spec, err := m.launchAether(i, dir, "", c)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Dir(spec.Args[3])
	for _, name := range aetherLast {
		path := filepath.Join(tmp, name)
		if raw, e := os.ReadFile(path); e != nil || string(raw) != "peer = 'old'" {
			t.Fatal("remembered gateway lost")
		}
		if e := os.WriteFile(path, []byte("peer = 'new'"), 0644); e != nil {
			t.Fatal(e)
		}
	}
	rotated := []byte(rand.Text())
	for _, name := range aetherIDs {
		raw, e := os.ReadFile(filepath.Join(tmp, name))
		if e != nil || !bytes.Equal(raw, original) {
			t.Fatal("identity lost")
		}
		if _, e = os.Stat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			t.Fatal("plaintext retained")
		}
		if e = os.WriteFile(filepath.Join(tmp, name), rotated, 0600); e != nil {
			t.Fatal(e)
		}
	}
	spec.cleanup()
	if c.checkpointFailed.Load() {
		t.Fatal("session checkpoint failed")
	}
	if _, err = os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("tmpfs workspace retained")
	}
	for _, name := range aetherLast {
		if raw, e := os.ReadFile(filepath.Join(dir, name)); e != nil || string(raw) != "peer = 'new'" {
			t.Fatal("new gateway not remembered")
		}
	}
	for _, name := range aetherIDs {
		b, e := os.ReadFile(filepath.Join(dir, name+".vault"))
		if e != nil || bytes.Contains(b, rotated) {
			t.Fatal("plaintext persisted")
		}
		b, e = m.vault.readIdentity(dir, i.Name, name)
		if e != nil || !bytes.Equal(b, rotated) {
			t.Fatal("rotated identity lost")
		}
	}
}

func TestVaultMigrationIsolation(t *testing.T) {
	aether := Instance{Kind: "aether", Name: "warp", Version: "v2.5.0", Port: 24000, Options: map[string]string{"mode": "wireguard"}}
	arman := firefoxTestProfile()
	other := Instance{Kind: "tor", Name: "tor1", Port: 24001}
	setup := func(root string) string {
		state, _ := json.Marshal([]Instance{aether, arman, other})
		dir := filepath.Join(root, "data", aether.Name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "instances.json"), state, 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	events := func(m *Manager, name string) string { return strings.Join(m.jobs[name].events, "\n") }
	const failed = "profile encryption failed"

	t.Run("linked root", func(t *testing.T) {
		disk := t.TempDir()
		if err := os.Chmod(disk, 0700); err != nil {
			t.Fatal(err)
		}
		setup(disk)
		root := filepath.Join(t.TempDir(), "cores")
		if err := os.Symlink(disk, root); err != nil {
			t.Fatal(err)
		}
		m, err := New(root)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if m.vault == nil || strings.Contains(events(m, aether.Name), failed) {
			t.Fatal("linked directory rejected", events(m, aether.Name))
		}
	})
	t.Run("unsafe root", func(t *testing.T) {
		root := t.TempDir()
		setup(root)
		if err := os.Chmod(root, 0777); err != nil {
			t.Fatal(err)
		}
		m, err := New(root)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if !strings.Contains(events(m, aether.Name), root) || strings.Contains(events(m, other.Name), failed) {
			t.Fatal("directory not named or unrelated core affected")
		}
	})
	t.Run("unsafe files", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("requires tmpfs")
		}
		root := t.TempDir()
		dir := setup(root)
		identity := filepath.Join(dir, "aether.toml")
		if err := os.WriteFile(identity, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		legacy := filepath.Join(root, "data", arman.Name)
		if _, err := prepareFirefox(arman, legacy, ""); err != nil {
			t.Fatal(err)
		}
		credentials := filepath.Join(legacy, armanDir, "credentials.json")
		for _, path := range []string{identity, credentials} {
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
		}
		m, err := New(root)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if !strings.Contains(events(m, aether.Name), identity) || !strings.Contains(events(m, arman.Name), credentials) || strings.Contains(events(m, other.Name), failed) {
			t.Fatal("wrong instances reported")
		}
		if _, err = m.launchAether(aether, dir, "", m.jobs[aether.Name]); err == nil {
			t.Fatal("would register a second device")
		}
		if _, err = m.launchFirefox(arman, legacy, m.jobs[arman.Name]); err == nil {
			t.Fatal("would reuse the imported token")
		}
		for _, path := range []string{identity, credentials} {
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
		}
		spec, err := m.launchAether(aether, dir, "", m.jobs[aether.Name])
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(spec.Args[3])
		spec.cleanup()
		if err != nil || string(raw) != "original" {
			t.Fatal("identity not recovered after repair", err)
		}
		if spec, err = m.launchFirefox(arman, legacy, m.jobs[arman.Name]); err != nil {
			t.Fatal(err)
		}
		spec.cleanup()
	})
}
