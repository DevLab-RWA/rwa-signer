// Package strict decodes JSON whose names must match exactly and appear once.
// encoding/json alone ignores letter case and keeps the last of repeated names.
package strict

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/devlab-rwa/rwa-spec/go/canon"
)

// Decode fills the struct v points to
func Decode(raw []byte, v any) error {
	doc, err := canon.Parse(raw)
	if err != nil {
		return err
	}
	if err := check(doc, reflect.TypeOf(v).Elem()); err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func check(v canon.Value, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch value := v.(type) {
	case string:
		if t == reflect.TypeFor[json.Number]() {
			return fmt.Errorf("%q must be a number without quotes", value)
		}
	case []canon.Value:
		if t.Kind() != reflect.Slice {
			return nil // json.Unmarshal names the wrong type
		}
		for _, item := range value {
			if err := check(item, t.Elem()); err != nil {
				return err
			}
		}
	case *canon.Object:
		if t.Kind() != reflect.Struct {
			return nil
		}
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			fields[name] = t.Field(i).Type
		}
		for _, name := range value.Keys() {
			field, ok := fields[name]
			if !ok {
				return fmt.Errorf("unknown field %q", name)
			}
			member, _ := value.Get(name)
			if err := check(member, field); err != nil {
				return err
			}
		}
	}
	return nil
}
