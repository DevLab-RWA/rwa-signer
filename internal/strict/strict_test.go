package strict

import (
	"encoding/json"
	"strings"
	"testing"
)

type document struct {
	Name  string      `json:"name"`
	Chain json.Number `json:"chain,omitempty"`
	Inner *struct {
		List []struct {
			ID string `json:"id"`
		} `json:"list"`
	} `json:"inner,omitempty"`
}

func TestDecode(t *testing.T) {
	var d document
	if err := Decode([]byte(`{"name":"a","chain":1,"inner":{"list":[{"id":"x"}]}}`), &d); err != nil || d.Name != "a" || d.Chain != "1" || d.Inner.List[0].ID != "x" {
		t.Fatal(d, err)
	}
	for raw, want := range map[string]string{
		`{"name":"a","name":"b"}`:                  "duplicate",
		`{"Name":"a"}`:                             `unknown field "Name"`,
		`{"name":"a","NAME":"b"}`:                  `unknown field "NAME"`,
		`{"inner":{"list":[{"id":"x","Id":"y"}]}}`: `unknown field "Id"`,
		`{"chain":"1"}`:                            "without quotes",
		`{"name":1}`:                               "cannot unmarshal",
		`{"inner":[]}`:                             "cannot unmarshal",
		`{"inner":{"list":{}}}`:                    "cannot unmarshal",
		`{"name":"a"} {}`:                          "trailing data",
		`[]`:                                       "cannot unmarshal",
		`{"name":`:                                 "EOF",
		"{\"\\u001b[2K\":1}":                       `\x1b`,
	} {
		var d document
		if err := Decode([]byte(raw), &d); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
}
