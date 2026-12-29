package main

import (
	"encoding/json"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/devlab-rwa/rwa-signer/internal/profile"
	"github.com/devlab-rwa/rwa-signer/internal/ui"
	"github.com/devlab-rwa/rwa-spec/go/canon"
	"github.com/devlab-rwa/rwa-spec/go/docref"
)

// Show normalized amounts: identical raw units represent different quantities at
// different tokenDecimals
func TestNormalizedAmount_MisleadingDecimals(t *testing.T) {
	amount := big.NewInt(1000000000000000000) // 1e18 raw units

	cases := []struct {
		decimals int
		want     string
	}{
		{decimals: 18, want: "1.000000000000000000"}, // 1 whole token
		{decimals: 0, want: "1000000000000000000"},   // 1 quintillion whole units
		{decimals: 2, want: "10000000000000000.00"},  // 1e16 whole units
		{decimals: 6, want: "1000000000000.000000"},  // 1e12 whole units
	}
	for _, c := range cases {
		got := normalizedAmount(amount, c.decimals)
		if got != c.want {
			t.Errorf("normalizedAmount(%s, %d) = %q, want %q", amount.String(), c.decimals, got, c.want)
		}
	}
}

func TestNormalizedAmount_Negative(t *testing.T) {
	got := normalizedAmount(big.NewInt(-1234), 2)
	if got != "-12.34" {
		t.Errorf("normalizedAmount(-1234, 2) = %q, want -12.34", got)
	}
}

func TestNormalizedAmount_Zero(t *testing.T) {
	if got := normalizedAmount(big.NewInt(0), 18); got != "0.000000000000000000" {
		t.Errorf("normalizedAmount(0, 18) = %q", got)
	}
}

func TestResolvePointer(t *testing.T) {
	doc, err := canon.Parse([]byte(`{"":"empty","a/b":"slash","m~n":"tilde","arr":["x","y"],"s":"scalar"}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ptr  string
		want string
		ok   bool
	}{
		{"/", "empty", true},
		{"/a~1b", "slash", true},
		{"/m~0n", "tilde", true},
		{"/arr/0", "x", true},
		{"/arr/1", "y", true},
		{"/arr/01", "", false},
		{"/arr/+1", "", false},
		{"/arr/-0", "", false},
		{"/arr/-", "", false},
		{"/arr/10", "", false},
		{"/missing", "", false},
		{"/s/x", "", false},
		{"s", "", false},
	}
	for _, c := range cases {
		v, ok := resolvePointer(doc, c.ptr)
		if ok != c.ok || (ok && displayString(v) != c.want) {
			t.Errorf("resolvePointer(%q) = %v, %v; want %q, %v", c.ptr, v, ok, c.want, c.ok)
		}
	}
	if v, ok := resolvePointer(doc, ""); !ok || v != doc {
		t.Errorf(`resolvePointer("") must return the whole document`)
	}
}

func TestLegalFields(t *testing.T) {
	if got := legalFields(nil); got != nil {
		t.Fatalf("absent legal produced %v", got)
	}
	const sum = "a4244f1bab68afd39467ad8bfa7904024342d9758de5e7b0af41819a02347cbe"
	got := legalFields(&profile.Legal{
		Wrapper:         "share",
		IssuerLEI:       "5493000EXAMPLE0LEI67",
		HolderRights:    "rights",
		MaturityDate:    "2030-12-31",
		RedemptionTerms: &docref.Ref{URI: "https://a/t", SHA256: sum},
		Rating:          &profile.Rating{Provider: "P", Grade: "AA", Ref: docref.Ref{URI: "https://a/r", SHA256: sum}},
	})
	want := []ui.Field{
		{Label: "legal wrapper", Value: "share"},
		{Label: "legal issuerLei", Value: "5493000EXAMPLE0LEI67"},
		{Label: "legal holderRights", Value: "rights"},
		{Label: "legal redemptionTerms", Value: "uri:https://a/t sha256:" + sum},
		{Label: "legal maturityDate", Value: "2030-12-31"},
		{Label: "legal rating", Value: "provider:P grade:AA uri:https://a/r sha256:" + sum},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if n := len(legalFields(&profile.Legal{Wrapper: "claim"})); n != 1 {
		t.Fatalf("wrapper-only produced %d lines", n)
	}
}

// The digest covers the rounded number, so the screen must show that one
func TestDisplayStringMatchesTheDigest(t *testing.T) {
	for literal, want := range map[string]string{"9007199254740993.0": "9007199254740992", "1.50": "1.5", "1e3": "1000", "42": "42"} {
		if got := displayString(json.Number(literal)); got != want {
			t.Errorf("%s is shown as %s, want %s", literal, got, want)
		}
	}
}

func TestParseTypedData_IsStrict(t *testing.T) {
	const good = `{"primaryType":"BurnAttestation","domain":{"name":"RWA-Supply-Attestation","version":"1","chainId":1,"verifyingContract":"0x1111111111111111111111111111111111111111"},"message":{"auditor":"0x1111111111111111111111111111111111111111","profileDigest":"0x1111111111111111111111111111111111111111111111111111111111111111","operationId":"0x1111111111111111111111111111111111111111111111111111111111111111","metadataDigest":"0x1111111111111111111111111111111111111111111111111111111111111111","amount":"1","nonce":"7","validUntil":1,"vault":"0x1111111111111111111111111111111111111111"}}`
	if _, err := parseTypedData([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{
		{`"chainId":1`, `"chainId":"1"`},
		{`"nonce":"7"`, `"nonce":"7","nonce":"42"`},
		{`"nonce":"7"`, `"nonce":"7","Nonce":"42"`},
		{`"message":`, `"MESSAGE":`},
	} {
		if _, err := parseTypedData([]byte(strings.Replace(good, c[0], c[1], 1))); err == nil {
			t.Errorf("%s was accepted", c[1])
		}
	}
}
