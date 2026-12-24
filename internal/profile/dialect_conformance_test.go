package profile

import (
	"encoding/json"
	"testing"

	"github.com/devlab-rwa/rwa-signer/internal/metadata"
	rwaspec "github.com/devlab-rwa/rwa-spec"
)

// envelopeCase models whole profile/metadata envelopeCases from
// vectors/schema-dialect-conformance.json, beyond assetSchema-only checks
type envelopeCase struct {
	Name        string          `json:"name"`
	Target      string          `json:"target"` // "profile" | "metadata"
	ExpectValid string          `json:"expectValid"`
	Note        string          `json:"note"`
	Document    json.RawMessage `json:"document"`
}

type envelopeConformanceFile struct {
	Dialect       string         `json:"dialect"`
	EnvelopeCases []envelopeCase `json:"envelopeCases"`
}

// Match shared envelopeCases for profiles and metadata, including unknown displayFields
// members. The test lives here because dialect cannot import profile.
func TestDialectEnvelopeConformance(t *testing.T) {
	raw, err := rwaspec.Files.ReadFile("vectors/schema-dialect-conformance.json")
	if err != nil {
		t.Fatalf("reading vectors/schema-dialect-conformance.json: %v", err)
	}
	var file envelopeConformanceFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parsing conformance vectors: %v", err)
	}
	if file.Dialect != "rwa-profile-assetSchema/1" {
		t.Fatalf("unexpected dialect id %q", file.Dialect)
	}
	if len(file.EnvelopeCases) == 0 {
		t.Fatal("conformance vector file has no envelopeCases")
	}

	ran := 0
	ranMetadata := 0
	for _, c := range file.EnvelopeCases {
		c := c
		validate := func(doc []byte) error { _, err := Validate(doc); return err }
		switch c.Target {
		case "profile":
			ran++
		case "metadata":
			ranMetadata++
			validate = func(doc []byte) error { _, err := metadata.Validate(doc); return err }
		default:
			t.Fatalf("case %q: unknown target %q", c.Name, c.Target)
		}
		t.Run(c.Name, func(t *testing.T) {
			err := validate(c.Document)
			switch c.ExpectValid {
			case "valid":
				if err != nil {
					t.Errorf("case %q: expected valid, got: %v", c.Name, err)
				}
			case "invalid":
				if err == nil {
					t.Errorf("case %q: expected invalid, but Validate accepted it", c.Name)
				}
			default:
				t.Fatalf("case %q: unknown expectValid value %q", c.Name, c.ExpectValid)
			}
		})
	}
	if ran == 0 || ranMetadata == 0 {
		t.Fatalf("envelopeCases ran %d profile and %d metadata cases, want both non-zero", ran, ranMetadata)
	}
}
