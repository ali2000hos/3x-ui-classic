package tuic

import (
	"github.com/apernet/quic-go"
	"testing"
)

func TestIndependentSessions(t *testing.T) {
	HistoryEnabled.Store(true)
	defer HistoryEnabled.Store(false)
	u := &User{SessionLimit: 2, Email: "demo"}
	s := &Server{users: NewUserRegistry(), activeConns: map[[16]byte]map[*quic.Conn]*User{}}
	a, b := new(quic.Conn), new(quic.Conn)
	if !s.registerConn(u, a) || !s.registerConn(u, b) || s.registerConn(u, new(quic.Conn)) {
		t.Fatal("concurrency cap")
	}
	s.meter(a).BytesUp.Add(3)
	s.meter(b).BytesDown.Add(7)
	m := Manager{servers: map[int]*managed{1: {server: s}}}
	rows, _ := m.Sessions(1, true)
	if len(rows) != 2 || rows[0].ID == rows[1].ID || rows[0].Up+rows[1].Up != 3 || rows[0].Down+rows[1].Down != 7 || rows[0].Up*rows[0].Down != 0 {
		t.Fatal(rows)
	}
	s.unregisterConn(u, a)
	if !s.registerConn(u, new(quic.Conn)) {
		t.Fatal("slot not released")
	}
	rows, _ = m.Sessions(1, true)
	if len(rows) != 3 || rows[2].Ended == 0 {
		t.Fatal("missing history")
	}
}
