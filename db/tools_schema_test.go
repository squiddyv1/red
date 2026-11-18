package db

import (
	"encoding/json"
	"testing"
)

// TestSanitizeToolSchema covers the required-key repair: a row seeded with
// required [""] (list_task_credentials) must lose the empty key, and a required
// key that names no declared property is just as unsatisfiable.
func TestSanitizeToolSchema(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		changed bool
	}{
		{
			name:    "empty required name",
			in:      `{"type":"object","required":[""],"properties":{}}`,
			want:    `{"type":"object","properties":{}}`,
			changed: true,
		},
		{
			name:    "required key not in properties",
			in:      `{"type":"object","required":["a","ghost"],"properties":{"a":{"type":"string"}}}`,
			want:    `{"properties":{"a":{"type":"string"}},"required":["a"],"type":"object"}`,
			changed: true,
		},
		{
			name:    "valid schema untouched",
			in:      `{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}}`,
			want:    `{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}}`,
			changed: false,
		},
		{
			name:    "no required untouched",
			in:      `{"type":"object","properties":{}}`,
			want:    `{"type":"object","properties":{}}`,
			changed: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, changed := sanitizeToolSchema(json.RawMessage(c.in))
			if changed != c.changed {
				t.Fatalf("changed = %v, want %v", changed, c.changed)
			}
			if !jsonEqual(t, got, json.RawMessage(c.want)) {
				t.Fatalf("schema = %s, want %s", got, c.want)
			}
		})
	}
}

func jsonEqual(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		t.Fatalf("unmarshal %s: %v", a, err)
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	ab, _ := json.Marshal(av)
	bb, _ := json.Marshal(bv)
	return string(ab) == string(bb)
}
