//go:build !s390x

package coremgr

import srp "github.com/ProtonMail/go-srp"

func protonProofs(version int, username, password, salt, modulus, server string) (ephemeral, proof, expected []byte, err error) {
	auth, err := srp.NewAuth(version, username, []byte(password), salt, modulus, server)
	if err != nil {
		return nil, nil, nil, errProtonLogin
	}
	p, err := auth.GenerateProofs(2048)
	if err != nil {
		return nil, nil, nil, errProtonLogin
	}
	return p.ClientEphemeral, p.ClientProof, p.ExpectedServerProof, nil
}
