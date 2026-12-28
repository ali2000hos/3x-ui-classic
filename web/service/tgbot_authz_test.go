package service

import "testing"

func TestClientMayCall(t *testing.T) {
	owns := func(email string) bool { return email == "mine" }
	for data, want := range map[string]bool{
		"client_traffic": true, "client_sub_links": true, "client_commands": true,
		"client_individual_links": true, "client_qr_links": true, "client_sub_links mine": true, "client_qr_links mine": true,
		"client_individual_links mine": true,
		"client_guide":                 true, "guide_ios": true, "guide_other": false, "client_one_link mine": true,
		"client_one_link other": false, "link_one mine 0": true, "link_one other 0": false, "link_one mine": false, "client_sub_links other": false,
		// admin actions, reachable by a forged button before the allow-list
		"get_backup": false, "add_client": false, "add_client_submit_enable": false,
		"reset_all_traffics": false, "reset_all_traffics_c": false, "get_banlogs": false,
		"onlines": false, "inbounds": false, "client_get_usage mine": false, "": false,
	} {
		if got := clientMayCall(data, owns); got != want {
			t.Errorf("clientMayCall(%q) = %v", data, got)
		}
	}
}
