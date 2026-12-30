package coremgr

import "os"

// closeWorkspaces runs last. A helper that did not end in time still has its files:
// they stay, for the next panel to remove.
func (m *Manager) closeWorkspaces() {
	m.workspaceMu.Lock()
	defer m.workspaceMu.Unlock()
	if m.workspaces != nil {
		_ = os.Remove(m.workspaces.Name())
		m.workspaces.Close()
		m.workspaces = nil
	}
}
