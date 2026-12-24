package sign

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	rwaspec "github.com/devlab-rwa/rwa-spec"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestDigest_ReproducesVectors(t *testing.T) {
	for _, name := range []string{"mint-eip712.json", "burn-eip712.json"} {
		raw, err := rwaspec.Files.ReadFile("vectors/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Digest           string `json:"digest"`
			SignerPrivateKey string `json:"signerPrivateKey"`
			Signature        string `json:"signature"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		key, err := crypto.HexToECDSA(strings.TrimPrefix(v.SignerPrivateKey, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Digest(common.HexToHash(v.Digest), key)
		if err != nil {
			t.Fatal(err)
		}
		if got := "0x" + hex.EncodeToString(sig); got != v.Signature {
			t.Errorf("%s: signature %s, want %s", name, got, v.Signature)
		}
	}
}

func TestDigest_NilKey(t *testing.T) {
	if sig, err := Digest(common.Hash{1}, nil); err == nil || !strings.Contains(err.Error(), "signing key is nil") {
		t.Errorf("Digest(nil key) = %x, %v; want a nil-key error", sig, err)
	}
}
