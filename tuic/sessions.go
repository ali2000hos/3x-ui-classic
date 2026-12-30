package tuic

import (
	"github.com/apernet/quic-go"
	"github.com/google/uuid"
	"sync/atomic"
	"time"
)

// Session contains application payload counters for one authenticated QUIC connection.
type Session struct {
	ID, Email                string
	Started, Ended, Up, Down int64
}

var HistoryEnabled atomic.Bool

type measuredConn struct {
	info    Session
	traffic UserTraffic
}

func (c *measuredConn) snapshot() Session {
	row := c.info
	row.Up = c.traffic.BytesUp.Load()
	row.Down = c.traffic.BytesDown.Load()
	return row
}
func (s *Server) beginSession(conn *quic.Conn, u *User) {
	if s.measured == nil {
		s.measured = map[*quic.Conn]*measuredConn{}
	}
	s.measured[conn] = &measuredConn{info: Session{ID: uuid.NewString(), Email: u.Email, Started: time.Now().UnixMilli()}}
}
func (s *Server) endSession(conn *quic.Conn) {
	if c := s.measured[conn]; c != nil {
		delete(s.measured, conn)
		if !HistoryEnabled.Load() {
			return
		}
		row := c.snapshot()
		row.Ended = time.Now().UnixMilli()
		s.recent = append(s.recent, row)
		if len(s.recent) > 512 {
			s.recent = s.recent[1:]
		}
	}
}
func (s *Server) meter(conn *quic.Conn) *UserTraffic {
	s.activeConnsMu.Lock()
	defer s.activeConnsMu.Unlock()
	if c := s.measured[conn]; c != nil {
		return &c.traffic
	}
	return nil
}
func (m *Manager) Sessions(id int, history bool) ([]Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	managed := m.servers[id]
	if managed == nil || managed.server == nil {
		return nil, false
	}
	s := managed.server
	s.activeConnsMu.Lock()
	defer s.activeConnsMu.Unlock()
	rows := make([]Session, 0, len(s.measured))
	for _, c := range s.measured {
		rows = append(rows, c.snapshot())
	}
	if !HistoryEnabled.Load() {
		s.recent = nil
	}
	if history && HistoryEnabled.Load() {
		rows = append(rows, s.recent...)
	}
	return rows, s.IsRunning()
}
