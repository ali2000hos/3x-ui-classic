package coremgr

import "errors"

// go-srp needs saferith, and its v0.33.0 does not load for GOARCH=s390x.
func protonProofs(int, string, string, string, string, string) (ephemeral, proof, expected []byte, err error) {
	return nil, nil, nil, errors.New("Proton sign-in is unavailable on s390x. Enter the service credentials manually")
}
