package coremgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Reserve separate halves of the /24 when both protocols are in use.
func writeSwan(i Instance, dir string, ca vpnIssuer, users map[string]string) error {
	cert, key, err := ca.issue(i.Options["host"], true)
	if err != nil {
		return err
	}
	if err = vpnWrite(dir, "x509/server.pem", cert); err != nil {
		return err
	}
	if err = vpnWrite(dir, "private/server.pem", key); err != nil {
		return err
	}
	if err = vpnWrite(dir, "x509ca/issuer.pem", vpnCertPEM(ca.cert.Raw)); err != nil {
		return err
	}
	network := strings.TrimSuffix(vpnPool(i), "0/24")
	var b strings.Builder
	b.WriteString("connections {\n")
	if useIKE(i) {
		fmt.Fprintf(&b, ` classic-ike {
  version = 2
  local_addrs = 0.0.0.0
  pools = classic-pool
  proposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048
  send_cert = always
  local {
   auth = pubkey
   certs = server.pem
   id = %s
  }
  remote {
   auth = eap-mschapv2
   eap_id = %%any
  }
  children {
   tunnel {
    local_ts = 0.0.0.0/0
    esp_proposals = aes256gcm16,aes256-sha256
    dpd_action = clear
   }
  }
  dpd_delay = 30s
 }
`, i.Options["host"])
	}
	if useL2TP(i) {
		b.WriteString(` classic-l2tp {
  version = 1
  local_addrs = 0.0.0.0
  proposals = aes256-sha256-modp2048
  local {
   auth = psk
  }
  remote {
   auth = psk
  }
  children {
   l2tp {
    mode = transport
    local_ts = dynamic[udp/1701]
    remote_ts = dynamic[udp]
    esp_proposals = aes256-sha256
    dpd_action = clear
   }
  }
  dpd_delay = 30s
 }
`)
	}
	b.WriteString("}\nsecrets {\n")
	var chap strings.Builder
	for username, pwd := range users {
		if useIKE(i) {
			fmt.Fprintf(&b, " eap-%x {\n  id = %s\n  secret = 0x%x\n }\n", []byte(username), username, pwd)
		}
		if useL2TP(i) {
			fmt.Fprintf(&chap, "%s classic \"%s\" *\n", username, pwd)
		}
	}
	if useL2TP(i) {
		fmt.Fprintf(&b, " ike-classic {\n  secret = 0x%x\n }\n", i.Options["psk"])
	}
	b.WriteString("}\n")
	if useIKE(i) {
		fmt.Fprintf(&b, "pools {\n classic-pool {\n  addrs = %s0/25\n }\n}\n", network)
	}
	if err = vpnWrite(dir, "swanctl.conf", []byte(b.String())); err != nil {
		return err
	}
	cfg := fmt.Sprintf(`charon {
  filelog {
    stdout {
      default = -1
      cfg = 0
      flush_line = yes
    }
  }
  plugins {
    vici {
      socket = unix://%s/charon.vici
    }
    stroke {
      load = no
    }
    socket-default {
      use_ipv6 = no
    }
  }
}
`, dir)
	if err = vpnWrite(dir, "strongswan.conf", []byte(cfg)); err != nil {
		return err
	}
	// An old mode must never leave a usable PPP account file.
	for _, name := range []string{"xl2tpd.conf", "chap-secrets", "options.ppp", "ready", "charon.vici", "l2tp-control", "l2tp.pid"} {
		if err = os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if !useL2TP(i) {
		return nil
	}
	if err = vpnWrite(dir, "chap-secrets", []byte(chap.String())); err != nil {
		return err
	}
	if err = vpnWrite(dir, "options.ppp", []byte("name classic\nchap-secrets "+dir+"/chap-secrets\nauth\nrequire-mschap-v2\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrefuse-eap\nnoccp\nmtu 1380\nmru 1380\nlcp-echo-interval 30\nlcp-echo-failure 4\n")); err != nil {
		return err
	}
	xl := fmt.Sprintf(`[global]
port = 1701
listen-addr = 0.0.0.0
[lns default]
ip range = %s130-%s254
local ip = %s129
require authentication = yes
refuse pap = yes
name = classic
pppoptfile = %s/options.ppp
length bit = yes
`, network, network, network, dir)
	return vpnWrite(dir, "xl2tpd.conf", []byte(xl))
}
func vpnEnvironment(dir string) []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "STRONGSWAN_CONF=" + dir + "/strongswan.conf", "SWANCTL_DIR=" + dir}
}
func swanCall(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, hostSwan, append(args, "--uri", "unix://"+dir+"/charon.vici")...)
	cmd.Dir = dir
	cmd.Env = vpnEnvironment(dir)
	return cmd.Output()
}
func vpnInputGuard(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "-A INPUT ") {
			return line == "-A INPUT -p udp -m udp --dport 1701 -m policy --dir in --pol none -j DROP"
		}
	}
	return false
}
func vpnPolicyProtected() bool {
	if !trustedVPNBinary(hostIPTables) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, hostIPTables, "-S", "INPUT")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	out, e := cmd.Output()
	return e == nil && vpnInputGuard(string(out))
}

var errHostSupervisor = errors.New("private VPN supervisor unavailable")
