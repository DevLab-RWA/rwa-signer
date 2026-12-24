// Package sign makes signatures the SupplyController and Safe contracts accept
package sign

import (
	"crypto/ecdsa"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Digest returns a 65-byte [R || S || V] signature with V=27/28 over the raw digest,
// without an EIP-191 prefix
func Digest(digest common.Hash, key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil {
		return nil, errors.New("attestation: signing key is nil")
	}
	sig, err := crypto.Sign(digest.Bytes(), key)
	if err != nil {
		return nil, fmt.Errorf("attestation: sign: %w", err)
	}
	sig[64] += 27 // crypto.Sign returns V as 0/1, ecrecover expects 27/28
	return sig, nil
}
