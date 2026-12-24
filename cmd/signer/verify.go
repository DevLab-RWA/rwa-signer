package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-signer/internal/output"
	"github.com/devlab-rwa/rwa-signer/internal/policy"
	"github.com/devlab-rwa/rwa-signer/internal/textsafe"
	"github.com/devlab-rwa/rwa-spec/go/eip712"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// runVerify checks a finished result against its package and the policy, without a key
func runVerify(args []string) error {
	if len(args) < 2 || strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-") {
		return fmt.Errorf("usage: signer verify <package.rwa> <signed-result.json> --policy <path>")
	}
	pkgPath, resultPath := args[0], args[1]
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "REQUIRED: path to the independent deployment policy file")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected extra arguments: %v", fs.Args())
	}
	if *policyPath == "" {
		return fmt.Errorf("--policy is required")
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return fmt.Errorf("loading --policy: %w", err)
	}
	req, err := loadRequest(pkgPath, pol)
	if err != nil {
		return err
	}
	result, err := output.Read(resultPath)
	if err != nil {
		return err
	}
	signers, err := verifyResult(req, pol, result)
	if err != nil {
		return fmt.Errorf("%s: %w", resultPath, err)
	}

	reference := "recordId " + req.meta.RecordID
	if req.td.PrimaryType == "BurnAttestation" {
		reference = "operationId " + req.td.Message.OperationID
	}
	names := make([]string, len(signers))
	for i, s := range signers {
		names[i] = s.Hex()
	}
	summary := fmt.Sprintf("OK: %s, %s, amount %s (raw %s) %s, nonce %s, valid until %s, digest %s, signed by %s",
		req.td.PrimaryType, reference, normalizedAmount(req.amount, req.prof.TokenDecimals), req.td.Message.Amount,
		req.prof.TokenUnit, req.td.Message.Nonce, req.validUntil.Format(time.RFC3339), req.digest.Hex(), strings.Join(names, ", "))
	fmt.Fprintln(os.Stdout, textsafe.SanitizeForTerminal(summary))
	return nil
}

// verifyResult requires the result to carry valid signatures over the request's hash
// from the policy's auditor or enough Safe owners, and returns the signers
func verifyResult(req *request, pol *policy.Policy, result output.SignedResult) ([]common.Address, error) {
	auditor := common.HexToAddress(pol.Auditor)
	if result.PrimaryType != req.td.PrimaryType {
		return nil, fmt.Errorf("primaryType %s does not match the package's %s", result.PrimaryType, req.td.PrimaryType)
	}
	if common.HexToAddress(result.Auditor) != auditor {
		return nil, fmt.Errorf("auditor %s does not match policy auditor %s", result.Auditor, auditor.Hex())
	}
	if !strings.EqualFold(result.TypedDataDigest, req.digest.Hex()) {
		return nil, fmt.Errorf("typedDataDigest %s does not match the package's digest %s", result.TypedDataDigest, req.digest.Hex())
	}
	sigs, err := hex.DecodeString(strings.TrimPrefix(result.Signature, "0x"))
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}

	if pol.Safe == nil {
		signer, err := recoverStrict(req.signHash, sigs)
		if err != nil {
			return nil, err
		}
		if signer != auditor {
			return nil, fmt.Errorf("signature recovers to %s, not the auditor %s", signer.Hex(), auditor.Hex())
		}
		return []common.Address{signer}, nil
	}

	var signers []common.Address
	for len(sigs) > 0 {
		n := min(65, len(sigs))
		signer, err := recoverStrict(req.signHash, sigs[:n])
		if err != nil {
			return nil, fmt.Errorf("owner signature %d: %w", len(signers)+1, err)
		}
		if !pol.Safe.IsOwner(signer) {
			return nil, fmt.Errorf("owner signature %d recovers to %s, which is not an owner of the Safe in the policy", len(signers)+1, signer.Hex())
		}
		// Safe requires strictly ascending owners, which also rules out duplicates
		if k := len(signers); k > 0 && bytes.Compare(signers[k-1][:], signer[:]) >= 0 {
			return nil, fmt.Errorf("owner signatures are repeated or not in ascending owner order")
		}
		signers = append(signers, signer)
		sigs = sigs[n:]
	}
	if len(signers) < pol.Safe.Threshold {
		return nil, fmt.Errorf("signed by %d owner(s), but the Safe needs %d", len(signers), pol.Safe.Threshold)
	}
	return signers, nil
}

// recoverStrict also rejects V outside 27/28 and high S, which the contract refuses
func recoverStrict(hash common.Hash, sig []byte) (common.Address, error) {
	if len(sig) != 65 {
		return common.Address{}, fmt.Errorf("signature must be 65 bytes, got %d", len(sig))
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64])
	if v := sig[64]; (v != 27 && v != 28) || !crypto.ValidateSignatureValues(v-27, r, s, true) {
		return common.Address{}, fmt.Errorf("signature must have V of 27 or 28 and a low S value")
	}
	return eip712.Recover(hash, sig)
}
