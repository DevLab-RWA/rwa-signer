package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-signer/internal/metadata"
	"github.com/devlab-rwa/rwa-signer/internal/policy"
	"github.com/devlab-rwa/rwa-signer/internal/profile"
	"github.com/devlab-rwa/rwa-signer/pkg/rwapkg"
	"github.com/devlab-rwa/rwa-spec/go/eip712"
	"github.com/ethereum/go-ethereum/common"
)

// request is a package that passed every package and policy check
type request struct {
	prof          *profile.Profile
	meta          *metadata.Metadata
	td            *typedData
	files         map[string][]byte // without manifest.json
	amount        *big.Int
	validUntil    time.Time
	maxValidUntil time.Time
	domain        eip712.Domain
	digest        common.Hash
	signHash      common.Hash // digest, or the Safe message hash for a Safe auditor
}

// loadRequest checks the package against itself and the policy, then computes the
// hash to sign
func loadRequest(pkgPath string, pol *policy.Policy) (*request, error) {
	zipBytes, err := rwapkg.ReadPackageFile(pkgPath, rwapkg.MaxCompressedSize)
	if err != nil {
		return nil, fmt.Errorf("reading package: %w", err)
	}

	files, err := rwapkg.Extract(zipBytes, rwapkg.DefaultOptions())
	if err != nil {
		return nil, fmt.Errorf("extracting package: %w", err)
	}

	manifestRaw, ok := files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("package is missing manifest.json")
	}
	manifest, err := rwapkg.ParseManifest(manifestRaw)
	if err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	// The manifest does not list itself in its file inventory
	filesExceptManifest := make(map[string][]byte, len(files))
	for k, v := range files {
		if k != "manifest.json" {
			filesExceptManifest[k] = v
		}
	}
	if err := manifest.VerifyFiles(filesExceptManifest); err != nil {
		return nil, fmt.Errorf("verifying package files against manifest: %w", err)
	}

	profileRaw, ok := files["profile.json"]
	if !ok {
		return nil, fmt.Errorf("package is missing profile.json")
	}
	prof, err := profile.Validate(profileRaw)
	if err != nil {
		return nil, fmt.Errorf("profile.json: %w", err)
	}

	metadataRaw, ok := files["metadata.json"]
	if !ok {
		return nil, fmt.Errorf("package is missing metadata.json")
	}
	meta, err := metadata.Validate(metadataRaw)
	if err != nil {
		return nil, fmt.Errorf("metadata.json: %w", err)
	}

	if err := prof.ValidateAsset(meta.Asset); err != nil {
		return nil, fmt.Errorf("metadata.json: asset does not conform to the project's Asset Profile: %w", err)
	}

	// Bind project and unit across profile/metadata; the contract checks hashes and
	// signatures, not JSON semantics
	if meta.ProjectID != prof.ProjectID {
		return nil, fmt.Errorf("metadata.json projectId %q does not match profile.json projectId %q", meta.ProjectID, prof.ProjectID)
	}
	if meta.IssuanceUnit != prof.TokenUnit {
		return nil, fmt.Errorf("metadata.json issuance.unit %q does not match profile.json tokenUnit %q", meta.IssuanceUnit, prof.TokenUnit)
	}
	if pol.ProjectID != prof.ProjectID {
		return nil, fmt.Errorf("profile.json projectId %s does not match policy projectId %s", prof.ProjectID, pol.ProjectID)
	}

	profileDigestHex := "0x" + hex.EncodeToString(prof.Digest[:])
	metadataDigestHex := "0x" + hex.EncodeToString(meta.Digest[:])
	if !strings.EqualFold(pol.ProfileDigest, profileDigestHex) {
		return nil, fmt.Errorf("recomputed profileDigest %s does not match policy profileDigest %s", profileDigestHex, pol.ProfileDigest)
	}
	if !strings.EqualFold(profileDigestHex, manifest.ProfileDigest) {
		return nil, fmt.Errorf("recomputed profileDigest %s does not match manifest.json profileDigest %s", profileDigestHex, manifest.ProfileDigest)
	}
	if !strings.EqualFold(metadataDigestHex, manifest.MetadataDigest) {
		return nil, fmt.Errorf("recomputed metadataDigest %s does not match manifest.json metadataDigest %s", metadataDigestHex, manifest.MetadataDigest)
	}

	typedDataRaw, ok := files["typed-data.json"]
	if !ok {
		return nil, fmt.Errorf("package is missing typed-data.json")
	}
	td, err := parseTypedData(typedDataRaw)
	if err != nil {
		return nil, fmt.Errorf("typed-data.json: %w", err)
	}
	if td.PrimaryType != manifest.PrimaryType {
		return nil, fmt.Errorf("typed-data.json primaryType %q does not match manifest.json primaryType %q", td.PrimaryType, manifest.PrimaryType)
	}

	if !strings.EqualFold(td.Message.ProfileDigest, profileDigestHex) {
		return nil, fmt.Errorf("typed-data.json message.profileDigest %s does not match recomputed profileDigest %s", td.Message.ProfileDigest, profileDigestHex)
	}
	if !strings.EqualFold(td.Message.MetadataDigest, metadataDigestHex) {
		return nil, fmt.Errorf("typed-data.json message.metadataDigest %s does not match recomputed metadataDigest %s", td.Message.MetadataDigest, metadataDigestHex)
	}

	amountFromMetadata, ok := new(big.Int).SetString(meta.IssuanceAmount, 10)
	if !ok {
		return nil, fmt.Errorf("internal error: metadata issuance.amount %q failed to re-parse", meta.IssuanceAmount)
	}
	amountFromTypedData, ok := new(big.Int).SetString(td.Message.Amount, 10)
	if !ok {
		return nil, fmt.Errorf("internal error: typed-data amount %q failed to re-parse", td.Message.Amount)
	}
	if amountFromMetadata.Cmp(amountFromTypedData) != 0 {
		return nil, fmt.Errorf("metadata issuance.amount %s does not equal typed-data amount %s", meta.IssuanceAmount, td.Message.Amount)
	}

	var recordKey [32]byte
	if td.PrimaryType == "MintAttestation" {
		if td.Message.RecordID != meta.RecordID {
			return nil, fmt.Errorf("typed-data.json message.recordId %q does not match metadata.json recordId %q", td.Message.RecordID, meta.RecordID)
		}
		recordKey = eip712.RecordKey(meta.RecordID)
		if "0x"+hex.EncodeToString(recordKey[:]) != strings.ToLower(td.Message.RecordKey) {
			return nil, fmt.Errorf("recomputed recordKey does not match typed-data.json message.recordKey")
		}
	}

	// Compare deployment values with the independent policy, never package-supplied defaults
	if pol.ChainID != td.Domain.ChainID.String() {
		return nil, fmt.Errorf("typed-data chainId %s does not match policy chainId %s", td.Domain.ChainID.String(), pol.ChainID)
	}
	if !strings.EqualFold(pol.Controller, td.Domain.VerifyingContract) {
		return nil, fmt.Errorf("typed-data verifyingContract %s does not match policy controller %s", td.Domain.VerifyingContract, pol.Controller)
	}
	if !strings.EqualFold(pol.Vault, td.Message.Vault) {
		return nil, fmt.Errorf("typed-data vault %s does not match policy vault %s", td.Message.Vault, pol.Vault)
	}
	if !strings.EqualFold(pol.Auditor, td.Message.Auditor) {
		return nil, fmt.Errorf("typed-data auditor %s does not match policy auditor %s", td.Message.Auditor, pol.Auditor)
	}

	// Bound expiry by both now and metadata.createdAt; a future creation time must not
	// extend policy lifetime
	createdAt, err := time.Parse(time.RFC3339, meta.CreatedAt)
	if err != nil {
		// Keep this conversion checked even though metadata.Validate requires RFC3339
		return nil, fmt.Errorf("internal error: metadata.json createdAt %q failed to re-parse: %w", meta.CreatedAt, err)
	}
	now := time.Now().UTC()
	validUntil := time.Unix(int64(td.Message.ValidUntil), 0).UTC()
	if !validUntil.After(now) {
		return nil, fmt.Errorf("typed-data validUntil %s is not after the current time %s; refusing to sign a zero, already-expired or non-future validUntil", validUntil.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	maxValidUntil := now.Add(pol.MaxAttestationLifetime)
	if fromCreated := createdAt.Add(pol.MaxAttestationLifetime); fromCreated.Before(maxValidUntil) {
		maxValidUntil = fromCreated
	}
	if validUntil.After(maxValidUntil) {
		return nil, fmt.Errorf("typed-data validUntil %s exceeds the maximum attestation lifetime of %s (max allowed: %s, the earlier of now+lifetime and metadata.createdAt+lifetime)", validUntil.Format(time.RFC3339), pol.MaxAttestationLifetime, maxValidUntil.Format(time.RFC3339))
	}

	domain := td.domain()
	var digest common.Hash
	switch td.PrimaryType {
	case "MintAttestation":
		digest, err = eip712.MintDigest(domain, td.mintAttestation())
	case "BurnAttestation":
		digest, err = eip712.BurnDigest(domain, td.burnAttestation())
	}
	if err != nil {
		return nil, fmt.Errorf("computing EIP-712 digest: %w", err)
	}
	// Safe owners sign the Safe message hash wrapping the attestation digest
	signHash := digest
	if pol.Safe != nil {
		signHash, err = eip712.SafeMessageHash(domain.ChainID, common.HexToAddress(td.Message.Auditor), digest)
		if err != nil {
			return nil, fmt.Errorf("computing the Safe message hash: %w", err)
		}
	}

	return &request{
		prof:          prof,
		meta:          meta,
		td:            td,
		files:         filesExceptManifest,
		amount:        amountFromTypedData,
		validUntil:    validUntil,
		maxValidUntil: maxValidUntil,
		domain:        domain,
		digest:        digest,
		signHash:      signHash,
	}, nil
}
