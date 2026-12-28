package service

import "testing"

func TestAdminsKeepTheirOwnDraft(t *testing.T) {
	withDraft(1, func() { client_Email, receiver_inbound_ID = "one", 7 })
	withDraft(2, func() { client_Email, receiver_inbound_ID = "two", 8 })
	withDraft(1, func() {
		if client_Email != "one" || receiver_inbound_ID != 7 {
			t.Error(client_Email, receiver_inbound_ID)
		}
	})
}
