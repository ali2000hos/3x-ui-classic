package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

type awgPlan struct {
	kernel []amneziawgkern.Desired
	in     []amneziawgnet.Desired
	out    []amneziawgnet.OutboundDesired
}

func (a *awgPlan) apply() error {
	// Release UDP ports before switching between kernel and embedded mode.
	if len(a.kernel) > 0 {
		for _, d := range a.kernel {
			amneziawgnet.GetManager().Remove(d.Instance.Id)
		}
	}
	return errors.Join(setKernelAWG(a.kernel), amneziawgnet.GetManager().Reconcile(a.in), amneziawgnet.GetOutboundManager().Reconcile(a.out))
}

func stopAWG() {
	stopKernelAWG()
	amneziawgnet.GetManager().StopAll()
	amneziawgnet.GetOutboundManager().StopAll()
}

func awgOptions(o amneziawg.Obfuscation31) amneziawgnet.DeviceOptions {
	return amneziawgnet.DeviceOptions{
		HeaderProtectionKey: o.HeaderProtectionKey, ContentPaddingAddition: o.ContentPaddingAddition,
		RekeyAfterTime: o.RekeyAfterTime, RekeyTimeout: o.RekeyTimeout, RejectAfterTime: o.RejectAfterTime,
		KeepaliveTimeout: o.KeepaliveTimeout, MaxHandshakeAttempts: o.MaxHandshakeAttempts,
		RandomTrailers: o.RandomTrailers, DisableCookies: o.DisableCookies,
	}
}

// Only the applied plan creates interfaces. Export and validation must not open sockets.
func (a *awgPlan) transform(raw []byte) (json_util.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	for i, row := range rows {
		if !amneziawg.IsAmneziaWGOutbound(row) {
			continue
		}
		var header struct{ Tag string }
		if err := json.Unmarshal(row, &header); err != nil {
			return nil, err
		}
		tag := header.Tag
		if len(tag) > 255 {
			return nil, fmt.Errorf("AmneziaWG tag exceeds SOCKS limit")
		}
		if err := amneziawg.ValidateAmneziaWGOutbound(tag, row); err != nil {
			return nil, err
		}
		inst, ok := amneziawg.InstanceFromOutbound(tag, row)
		if !ok {
			return nil, fmt.Errorf("invalid AmneziaWG outbound %q", tag)
		}
		a.out = append(a.out, amneziawgnet.OutboundDesired{Instance: inst, Options: awgOptions(inst.Obfuscation)})
		bridge := map[string]any{"address": "127.0.0.1", "port": amneziawgnet.EgressPort(), "users": []any{map[string]string{"user": tag, "pass": amneziawgnet.SocksPassword()}}}
		rows[i], _ = json.Marshal(map[string]any{"protocol": "socks", "tag": tag, "settings": map[string]any{"servers": []any{bridge}}})
	}
	if len(a.out) == 0 {
		return raw, nil
	}
	return json.Marshal(rows)
}

func redactAWG(b []byte) []byte {
	return bytes.ReplaceAll(b, []byte(amneziawgnet.SocksPassword()), []byte("REDACTED"))
}
