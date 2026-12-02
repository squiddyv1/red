package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// PG: the record_fact schema upgrade adds artifacts to an existing row while
// preserving the other properties and the (possibly user-edited) description.
func TestSeedRecordFactArtifactsSchemaUpgrade(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	var seed agent.ToolSeed
	for _, s := range agent.BuiltinToolSeeds() {
		if s.Key == "record_fact" {
			seed = s
			break
		}
	}
	if seed.Key == "" {
		t.Fatal("record_fact missing from BuiltinToolSeeds")
	}
	full, err := json.Marshal(seed.Schema)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the shared row as the code seed expects it for other tests.
	t.Cleanup(func() { _ = pg.UpsertToolForce(seed.Key, seed.Desc, full, mustJSON(seed.Agents)) })

	// An older build stored the same schema without the artifacts property.
	var old map[string]any
	if err := json.Unmarshal(full, &old); err != nil {
		t.Fatal(err)
	}
	props, _ := old["properties"].(map[string]any)
	if props == nil {
		t.Fatalf("record_fact seed has no properties: %s", full)
	}
	delete(props, "artifacts")
	oldSchema, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertToolForce("record_fact", "old description", oldSchema, mustJSON([]string{"worker"})); err != nil {
		t.Fatal(err)
	}

	for range 2 { // idempotent
		seedRecordFactArtifactsSchema(pg)
	}
	tool, err := pg.GetTool("record_fact")
	if err != nil || tool == nil {
		t.Fatalf("record_fact row lost: %v", err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties["artifacts"]) == 0 {
		t.Fatalf("schema upgrade did not add artifacts: %s", tool.Schema)
	}
	if len(schema.Properties["summary"]) == 0 {
		t.Fatalf("schema upgrade dropped an existing property: %s", tool.Schema)
	}
	if tool.Description != "old description" {
		t.Fatalf("schema upgrade overwrote the description: %q", tool.Description)
	}
}
