package service

import "github.com/mhsanaei/3x-ui/v2/logger"

// restartOnClientRemove reports whether the admin wants Xray restarted after disabling or
// deleting a client. The core drops only the credential, so open connections outlive it.
func (s *InboundService) restartOnClientRemove() bool {
	on, err := (&SettingService{}).GetRestartXrayOnClientRemove()
	if err != nil {
		logger.Warning("get restartXrayOnClientRemove failed:", err)
	}
	return on
}
