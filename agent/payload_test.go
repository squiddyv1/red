package agent

// C8 golden tests: payload decoding tolerates nil/malformed payloads, and the two
// fallback rules are not obvious from the call sites — nodeSummary prefers
// "summary" (an empty string does NOT fall through to "text"), and compactNode
// keeps a nil summary when the payload is absent or malformed.

import (
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestNodeSummaryFallbacks(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{"nil node", "", ""},
		{"empty payload", "", ""},
		{"malformed", `{`, ""},
		{"summary", `{"summary":"the summary"}`, "the summary"},
		{"text only", `{"text":"the text"}`, "the text"},
		{"summary wins over text", `{"summary":"s","text":"t"}`, "s"},
		{"empty summary does not fall through", `{"summary":"","text":"t"}`, ""},
		{"non-string summary", `{"summary":42,"text":"t"}`, "t"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var n *db.Node
			if tc.name != "nil node" {
				n = &db.Node{Payload: []byte(tc.payload)}
			}
			if got := nodeSummary(n); got != tc.want {
				t.Fatalf("nodeSummary=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestCompactNodeToleratesMissingPayload(t *testing.T) {
	cases := []struct {
		name string
		node *db.Node
		want map[string]any
	}{
		{
			name: "nil payload",
			node: &db.Node{ID: 7, State: "open"},
			want: map[string]any{"id": int64(7), "state": "open", "summary": nil},
		},
		{
			name: "malformed payload",
			node: &db.Node{ID: 7, State: "open", Payload: []byte(`{`)},
			want: map[string]any{"id": int64(7), "state": "open", "summary": nil},
		},
		{
			name: "summary",
			node: &db.Node{ID: 7, State: "open", Payload: []byte(`{"summary":"s","detail":"d"}`)},
			want: map[string]any{"id": int64(7), "state": "open", "summary": "s"},
		},
		{
			name: "inherited",
			node: &db.Node{ID: 7, State: "open", Inherited: true, SourceTaskID: 9, Payload: []byte(`{"summary":"s"}`)},
			want: map[string]any{"id": int64(7), "state": "open", "summary": "s", "inherited": true, "source_task_id": int64(9)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := compactNode(tc.node); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("compactNode=%#v want=%#v", got, tc.want)
			}
		})
	}
}

func TestCompactFindingAddsOnlyPresentVulnFields(t *testing.T) {
	cases := []struct {
		name string
		node *db.Node
		want map[string]any
	}{
		{
			name: "missing payload",
			node: &db.Node{ID: 3, State: "confirmed"},
			want: map[string]any{"id": int64(3), "state": "confirmed", "summary": nil},
		},
		{
			name: "empty vuln fields",
			node: &db.Node{ID: 3, State: "confirmed", Payload: []byte(`{"summary":"s","vulnclass":"","severity":null}`)},
			want: map[string]any{"id": int64(3), "state": "confirmed", "summary": "s"},
		},
		{
			name: "vuln fields",
			node: &db.Node{ID: 3, State: "confirmed", Payload: []byte(`{"summary":"s","vulnclass":"SQLi","severity":"high"}`)},
			want: map[string]any{"id": int64(3), "state": "confirmed", "summary": "s", "vulnclass": "SQLi", "severity": "high"},
		},
		{
			name: "mirrored triage status",
			node: &db.Node{ID: 3, State: "confirmed", Payload: []byte(`{"summary":"s","status":"false_positive"}`)},
			want: map[string]any{"id": int64(3), "state": "confirmed", "summary": "s", "status": "false_positive"},
		},
		{
			name: "empty status omitted",
			node: &db.Node{ID: 3, State: "confirmed", Payload: []byte(`{"summary":"s","status":""}`)},
			want: map[string]any{"id": int64(3), "state": "confirmed", "summary": "s"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := compactFinding(tc.node); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("compactFinding=%#v want=%#v", got, tc.want)
			}
		})
	}
}
