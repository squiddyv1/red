package agent

// taskContextTools are the domain tools whose handlers need the RUN's task-bound
// stores (the ExplorationStore and/or the task id). There are two species:
//
//   - the readExpTool / writeExpTool wrappers, whose shared needExploration guard
//     refuses with "requires a task context (exploration graph)";
//   - tools that keep a bespoke guard but still cannot work without a task
//     (add_task_scope, list_untested_assets, report_finding, set_goals,
//     set_constraints) — their error text is tailored, the requirement is not.
//
// The distinction matters at tool-assembly time: server.buildDomainReg builds a
// registry ToolSet with a nil ExplorationStore and taskID=0, so these handlers can
// only ever refuse there. The tools table can still bind such a tool to a task-run
// agent (worker/planner/mainagent) whose base list does not contain it — a stale
// binding or a manual edit. Injecting the registry copy would surface a tool that
// looks callable to the model and fails every call; instead it is not injected, and
// the run keeps only its own per-task instance (when its role owns one).
//
// Keep in sync with readExpTool/writeExpTool call sites; TestRequiresTaskContext-
// CoversExplorationTools fails if a wrapped tool is left out.
var taskContextTools = map[string]bool{
	"add_hint":                    true,
	"add_intent":                  true,
	"add_task_scope":              true,
	"expand_digest":               true,
	"get_worker_output":           true,
	"get_worker_trace":            true,
	"goal_met":                    true,
	"graph_overview":              true,
	"ingest_bbot":                 true,
	"ingest_scan_output":          true,
	"kill_work":                   true,
	"list_facts":                  true,
	"list_findings":               true,
	"list_goals":                  true,
	"list_planning_continuations": true,
	"list_untested_assets":        true,
	"list_worker_traces":          true,
	"node_detail":                 true,
	"prove_goal":                  true,
	"record_coverage":             true,
	"record_fact":                 true,
	"report_finding":              true,
	"report_planning_wait":        true,
	"search_all_worker_traces":    true,
	"set_constraints":             true,
	"set_goals":                   true,
	"steer_work":                  true,
}

// RequiresTaskContext reports whether name is a domain tool that cannot run
// outside a task. Task-run agents (RunInfo.TaskID > 0) always build their own
// per-task tools, so a task-less registry instance of these must never be injected
// into one of their runs.
func RequiresTaskContext(name string) bool { return taskContextTools[name] }
