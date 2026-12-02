package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/textutil"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "List the [confirmed findings] of this task and directly related tasks (compact: id+task_id+intent_id+vulnclass+severity+summary+state+status). Related-task entries carry source_task_id/inherited=true and are read-only. Only findings here; for ordinary exploration facts use list_facts, for details node_detail(id).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> the intent id that produced it
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "Page through the [exploration facts/conclusions] of this task and directly related tasks, newest first (compact: id+summary+state; overlong summaries are truncated — full text via node_detail(id)). All parameters optional: limit (default 20, max 100), before (cursor; pass the previous page's next_before for an older page; omit/0 = the newest page), q (filter by summary keyword). Returns {facts, total, has_more, next_before}: total is the filtered count; when has_more=true, keep paging with next_before. Related-task entries carry source_task_id/inherited=true and are read-only. For findings see list_findings.",
		obj(map[string]any{
			"limit":  intp("number of entries to return, default 20, max 100"),
			"before": intp("pagination cursor: return only older facts with id below this value; omit or 0 = the newest page"),
			"q":      str("filter facts by summary keyword (case-insensitive); omit = no filter"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // pass it back to get the next (older) page
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok {
		if head, cut := textutil.CutRunes(s, factSummaryMax); cut {
			m["summary"] = head + "…"
			m["summary_truncated"] = true
		}
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "Fetch the full content of an [exploration graph node] by id from this task or a directly related task. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets/asset_neighbors.",
		obj(map[string]any{"id": idp("exploration graph node id (not an asset id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id is required"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant an asset, use list_assets / asset_neighbors (assets and exploration nodes are different id spaces; an asset id cannot be passed to node_detail).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n.Kind == db.KindFact {
				clone := *n
				clone.Payload = t.renderFactArtifactsPayload(n)
				return jsonResult(&clone)
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

type renderedFactArtifact struct {
	Path    string `json:"path"`
	What    string `json:"what"`
	Missing bool   `json:"missing,omitempty"`
	Status  string `json:"status,omitempty"`
}

// renderFactArtifactsPayload expands task-relative Run Artifact pointers in a Fact
// payload copy into absolute paths and marks deleted/escaped files "(missing)".
func (t *ToolSet) renderFactArtifactsPayload(n *db.Node) json.RawMessage {
	if n == nil || len(n.Payload) == 0 {
		return nil
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return n.Payload
	}
	rawArts, hasArts := payload["artifacts"]
	if !hasArts {
		return n.Payload
	}
	var arts []factArtifact
	if err := json.Unmarshal(rawArts, &arts); err != nil || len(arts) == 0 {
		return n.Payload
	}
	nodeTaskID := t.effectiveTaskID()
	if n.Inherited && n.SourceTaskID > 0 {
		nodeTaskID = n.SourceTaskID
	}
	if strings.TrimSpace(t.workBase) == "" || nodeTaskID <= 0 {
		return n.Payload
	}
	rendered := make([]renderedFactArtifact, 0, len(arts))
	for _, art := range arts {
		absPath, exists := resolveTaskArtifactForDetail(t.workBase, nodeTaskID, art.Path)
		item := renderedFactArtifact{Path: absPath, What: art.What}
		if !exists {
			item.Missing = true
			item.Status = "(missing)"
		}
		rendered = append(rendered, item)
	}
	b, err := json.Marshal(rendered)
	if err != nil {
		return n.Payload
	}
	payload["artifacts"] = json.RawMessage(b)
	out, err := json.Marshal(payload)
	if err != nil {
		return n.Payload
	}
	return out
}

func resolveTaskArtifactForDetail(workBase string, taskID int64, taskRelPath string) (string, bool) {
	p := strings.TrimSpace(taskRelPath)
	for _, el := range strings.Split(filepath.ToSlash(p), "/") {
		if el == ".." {
			return p, false
		}
	}
	rel := filepath.FromSlash(p)
	if rel == "" || rel == "." || !filepath.IsLocal(rel) {
		return p, false
	}
	taskDir := filepath.Join(workBase, "tasks", strconv.FormatInt(taskID, 10))
	if absTaskDir, err := filepath.Abs(taskDir); err == nil {
		taskDir = absTaskDir
	}
	absPath := filepath.Join(taskDir, rel)
	realTaskDir, err := filepath.EvalSymlinks(taskDir)
	if err != nil {
		return absPath, false
	}
	realFile, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return absPath, false
	}
	r, err := filepath.Rel(realTaskDir, realFile)
	if err != nil || r == "." || !filepath.IsLocal(r) {
		return absPath, false
	}
	fi, err := os.Stat(realFile)
	if err != nil || !fi.Mode().IsRegular() {
		return absPath, false
	}
	return absPath, true
}
