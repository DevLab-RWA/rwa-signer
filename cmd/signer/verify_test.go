package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-signer/internal/sign"
	"github.com/devlab-rwa/rwa-spec/go/eip712"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

type verifyFixture struct {
	t                       *testing.T
	bin                     string
	pkgPath, policy, result string
}

func (f verifyFixture) run(args ...string) (string, error) {
	f.t.Helper()
	return runSigner(f.t, f.bin, "", append([]string{"verify"}, args...)...)
}

func (f verifyFixture) accept(want ...string) {
	f.t.Helper()
	out, err := f.run(f.pkgPath, f.result, "--policy", f.policy)
	if err != nil {
		f.t.Fatalf("verify: %v\n%s", err, out)
	}
	for _, w := range append(want, "OK: ") {
		if !strings.Contains(out, w) {
			f.t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

// reject expects exit status 1 and an error containing want
func (f verifyFixture) reject(pkgPath, result, policy, want string) {
	f.t.Helper()
	out, err := f.run(pkgPath, result, "--policy", policy)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		f.t.Fatalf("err = %v, want exit status 1\n%s", err, out)
	}
	if !strings.Contains(out, want) || strings.Contains(out, "OK:") {
		f.t.Errorf("output lacks %q or reports OK:\n%s", want, out)
	}
}

// edited writes a changed copy of the result
func (f verifyFixture) edited(edit func(r map[string]any)) string {
	f.t.Helper()
	raw, err := os.ReadFile(f.result)
	if err != nil {
		f.t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		f.t.Fatal(err)
	}
	edit(r)
	if raw, err = json.Marshal(r); err != nil {
		f.t.Fatal(err)
	}
	return writeTemp(f.t, "result.json", raw)
}

// rezip changes one file of a package and leaves the manifest as it is
func rezip(t *testing.T, raw []byte, name string, edit func([]byte) []byte) []byte {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range archive.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if files[f.Name], err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
	}
	changed := edit(files[name])
	if bytes.Equal(changed, files[name]) {
		t.Fatalf("%s did not change: %s", name, changed)
	}
	files[name] = changed
	var manifest map[string]any
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	for _, f := range manifest["files"].([]any) {
		if entry := f.(map[string]any); entry["path"] == name {
			sum := sha256.Sum256(changed)
			entry["sha256"], entry["size"] = hex.EncodeToString(sum[:]), len(changed)
		}
	}
	if files["manifest.json"], err = json.Marshal(manifest); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func signedFixture(t *testing.T, ov docOverrides) verifyFixture {
	t.Helper()
	dir := t.TempDir()
	pkg := buildPackageWithOverrides(t, testChainID, testController, testVault, ov)
	policyPath := writePolicyFile(t, dir, testChainID, testController, testVault, testProjectID, pkg)
	if o := signPackage(t, pkg, dir, policyPath, pkg.password+"\n", "--yes", "--unsafe-test-mode"); o.err != nil {
		t.Fatalf("sign: %v\n%s", o.err, o.stderr)
	}
	return verifyFixture{t, buildSignerBinary(t, findGoBinary(t), ""), filepath.Join(dir, "request.rwa"), policyPath, filepath.Join(dir, "signed-result.json")}
}

func TestE2E_VerifyAcceptsSignedResults(t *testing.T) {
	signedFixture(t, docOverrides{}).accept("MintAttestation", "recordId ", "nonce 42")
	signedFixture(t, docOverrides{burn: true}).accept("BurnAttestation", "operationId 0x")
}

func TestE2E_VerifyRejectsMismatches(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := signedFixture(t, docOverrides{key: key})
	set := func(field string, value any) string {
		return f.edited(func(r map[string]any) { r[field] = value })
	}
	editSig := func(edit func(sig []byte) []byte) string {
		return f.edited(func(r map[string]any) {
			sig := common.FromHex(r["signature"].(string))
			r["signature"] = "0x" + hex.EncodeToString(edit(sig))
		})
	}

	raw, err := os.ReadFile(f.pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Some bytes of a ZIP header have no effect, so break the content of a file
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := archive.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	broken := append([]byte(nil), raw...)
	broken[offset] ^= 0xff
	f.reject(writeTemp(t, "broken.rwa", broken), f.result, f.policy, "package")

	other := buildPackageWithOverrides(t, testChainID, testController, testVault, docOverrides{key: key, nonce: "43"})
	f.reject(writeTemp(t, "other.rwa", other.zipBytes), f.result, f.policy, "does not match the package's digest")

	expired := buildPackageWithOverrides(t, testChainID, testController, testVault, docOverrides{key: key, createdAt: time.Now().Add(-48 * time.Hour), validUntil: time.Now().Add(-time.Hour)})
	f.reject(writeTemp(t, "expired.rwa", expired.zipBytes), f.result, f.policy, "is not after the current time")

	var pol map[string]any
	rawPolicy, err := os.ReadFile(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		t.Fatal(err)
	}
	pol["vault"] = testController
	if rawPolicy, err = json.Marshal(pol); err != nil {
		t.Fatal(err)
	}
	f.reject(f.pkgPath, f.result, writeTemp(t, "policy.json", rawPolicy), "does not match policy vault")

	f.reject(f.pkgPath, set("primaryType", "BurnAttestation"), f.policy, "does not match the package's MintAttestation")
	f.reject(f.pkgPath, set("auditor", testVault), f.policy, "does not match policy auditor")
	f.reject(f.pkgPath, set("typedDataDigest", "0x"+strings.Repeat("11", 32)), f.policy, "does not match the package's digest")
	f.reject(f.pkgPath, set("extra", 1), f.policy, "unknown field")

	foreign, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	foreignSigned := f.edited(func(r map[string]any) {
		sig, err := sign.Digest(common.HexToHash(r["typedDataDigest"].(string)), foreign)
		if err != nil {
			t.Fatal(err)
		}
		r["signature"] = "0x" + hex.EncodeToString(sig)
	})
	f.reject(f.pkgPath, foreignSigned, f.policy, "not the auditor")
	f.reject(f.pkgPath, editSig(func(s []byte) []byte { return append(s, s...) }), f.policy, "must be 65 bytes")
	f.reject(f.pkgPath, editSig(func(s []byte) []byte { s[64] -= 27; return s }), f.policy, "V of 27 or 28")
	f.reject(f.pkgPath, editSig(func(s []byte) []byte {
		high := new(big.Int).Sub(crypto.S256().Params().N, new(big.Int).SetBytes(s[32:64]))
		high.FillBytes(s[32:64])
		s[64] = 55 - s[64]
		return s
	}), f.policy, "low S")
}

func TestE2E_VerifyRequiresArguments(t *testing.T) {
	f := signedFixture(t, docOverrides{})
	for _, args := range [][]string{
		{},
		{f.pkgPath, "--policy", f.policy},
		{f.pkgPath, f.result},
		{f.pkgPath, f.result, "--policy", f.policy, "extra"},
	} {
		if out, err := f.run(args...); err == nil {
			t.Errorf("verify %v succeeded:\n%s", args, out)
		}
	}
}

func TestE2E_VerifySafeResults(t *testing.T) {
	keyA, errA := crypto.GenerateKey()
	keyB, errB := crypto.GenerateKey()
	outsider, errX := crypto.GenerateKey()
	if err := errors.Join(errA, errB, errX); err != nil {
		t.Fatal(err)
	}
	addrA, addrB := crypto.PubkeyToAddress(keyA.PublicKey), crypto.PubkeyToAddress(keyB.PublicKey)
	if addrA.Cmp(addrB) > 0 {
		keyA, keyB, addrA, addrB = keyB, keyA, addrB, addrA
	}

	dir := t.TempDir()
	pkg := buildPackageWithOverrides(t, testChainID, testController, testVault, docOverrides{auditor: testSafe, key: keyA})
	policyPath := writeSafePolicy(t, dir, pkg, []string{addrA.Hex(), addrB.Hex()}, 2)
	bin := buildSignerBinary(t, findGoBinary(t), "")
	pkgPath := filepath.Join(dir, "request.rwa")
	if err := os.WriteFile(pkgPath, pkg.zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	shares := []string{filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")}
	keyBPath, keyBPassword, _ := newKeystoreForKey(t, keyB)
	for i, ks := range [][2]string{{pkg.keystorePath, pkg.password}, {keyBPath, keyBPassword}} {
		if out, err := runSigner(t, bin, ks[1]+"\n", "sign", pkgPath, "--keystore", ks[0], "--policy", policyPath, "--out", shares[i], "--yes", "--unsafe-test-mode"); err != nil {
			t.Fatalf("sign: %v\n%s", err, out)
		}
	}
	if out, err := runSigner(t, bin, "", "combine", "--policy", policyPath, shares[1], shares[0]); err != nil {
		t.Fatalf("combine: %v\n%s", err, out)
	}
	f := verifyFixture{t, bin, pkgPath, policyPath, filepath.Join(dir, "signed-result.json")}
	f.accept(addrA.Hex() + ", " + addrB.Hex())
	f.reject(pkgPath, shares[0], policyPath, "unknown field")

	var digest common.Hash
	f.edited(func(r map[string]any) { digest = common.HexToHash(r["typedDataDigest"].(string)) })
	chainID, _ := new(big.Int).SetString(testChainID, 10)
	safeHash, err := eip712.SafeMessageHash(chainID, common.HexToAddress(testSafe), digest)
	if err != nil {
		t.Fatal(err)
	}
	sigA, errA := sign.Digest(safeHash, keyA)
	sigB, errB := sign.Digest(safeHash, keyB)
	sigX, errX := sign.Digest(safeHash, outsider)
	direct, errD := sign.Digest(digest, keyA)
	if err := errors.Join(errA, errB, errX, errD); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, want string
		sigs       [][]byte
	}{
		{"below threshold", "but the Safe needs 2", [][]byte{sigA}},
		{"wrong order", "ascending owner order", [][]byte{sigB, sigA}},
		{"repeated owner", "ascending owner order", [][]byte{sigA, sigA}},
		{"outsider", "not an owner", [][]byte{sigA, sigX}},
		{"attestation digest signed directly", "not an owner", [][]byte{direct, sigB}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := f
			f.t = t
			var all []byte
			for _, s := range c.sigs {
				all = append(all, s...)
			}
			result := f.edited(func(r map[string]any) { r["signature"] = "0x" + hex.EncodeToString(all) })
			f.reject(pkgPath, result, policyPath, c.want)
		})
	}
}
