package agent

// Node payload decoding (C8). Exploration nodes keep a free-form JSON object in
// db.Node.Payload; these helpers cover the two shapes used across the package — the
// decoded map and one string field. Both tolerate a nil node and an empty/malformed
// payload the same way the inline json.Unmarshal calls did: lookups then yield nil.

import (
	"encoding/json"

	"github.com/Autumn-27/artex/db"
)

// payloadMap decodes a node's payload into a map, ignoring malformed JSON.
func payloadMap(n *db.Node) map[string]any {
	if n == nil {
		return nil
	}
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	return p
}

// payloadString returns payload[key] when it is a string, else "".
func payloadString(n *db.Node, key string) string {
	s, _ := payloadMap(n)[key].(string)
	return s
}
