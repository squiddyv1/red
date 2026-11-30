package db

import (
	"strconv"
	"testing"
)

// Ticket 25: the coverage graph and the finding asset tree must choose the same
// parent for the same asset. These tests cover the divergent cases R1–R4 and
// N1 from the ticket: partial service/endpoint rows (domain/root_domain NULL)
// whose host lives only in the URL or IP, and the apex root not being loaded for
// a service/endpoint ancestor. Fixtures are inserted with seedTreeAsset because
// the Upsert* path normalizes these rows away.

// coverageParentOf returns the parent key a coverage graph assigned to key.
func coverageParentOf(graph *CoverageGraphData, key string) string {
	for _, e := range graph.Edges {
		if e.Src == key {
			return e.Dst
		}
	}
	return ""
}

// assertAssetParent builds both views and asserts the asset has the same parent
// in each, equal to want.
func assertAssetParent(t *testing.T, d *DB, taskID, assetID int64, want string) {
	t.Helper()
	graph, err := d.Assets().BuildCoverageGraph(taskID, 0)
	if err != nil {
		t.Fatalf("coverage graph: %v", err)
	}
	coverageParent := coverageParentOf(graph, assetKey(assetID))

	tree, err := d.BuildFindingAssetTree(FindingFilter{TaskID: strconv.FormatInt(taskID, 10)})
	if err != nil {
		t.Fatalf("finding asset tree: %v", err)
	}
	node := nodeByKey(tree, assetKey(assetID))
	if node == nil {
		t.Fatalf("asset %s missing from the finding tree", assetKey(assetID))
	}
	if coverageParent != want {
		t.Errorf("coverage parent: want %s, got %q", want, coverageParent)
	}
	if node.Parent != want {
		t.Errorf("tree parent: want %s, got %q", want, node.Parent)
	}
	if coverageParent != node.Parent {
		t.Errorf("builders disagree: coverage %q, tree %q", coverageParent, node.Parent)
	}
}

func mustScope(t *testing.T, d *DB, taskID int64, kind, value string) {
	t.Helper()
	if _, err := d.Assets().AddAgentScope(taskID, kind, value, "test", "manual"); err != nil {
		t.Fatalf("add %s scope %q: %v", kind, value, err)
	}
}

// anchorAsset pulls an asset into the coverage graph without a findable scope
// key (the partial rows have no domain/root_domain/ip matching a scope).
func anchorAsset(t *testing.T, d *DB, tk *Task, assetID int64) {
	t.Helper()
	if _, err := d.Exploration(tk.ExplorationID).AddNode(KindFact,
		map[string]any{"summary": "fixture anchor"}, 0, "confirmed", "worker", []int64{assetID}); err != nil {
		t.Fatalf("anchor asset %d: %v", assetID, err)
	}
}

func cleanupParentFixtures(d *DB, taskID int64, assetIDs ...int64) {
	d.DeleteFindingsByTask(taskID)   //nolint:errcheck
	d.DeleteTask(taskID)             //nolint:errcheck
	d.Assets().DeleteByIDs(assetIDs) //nolint:errcheck
}

// addFindings attaches one finding to each asset id.
func addFindings(t *testing.T, d *DB, taskID int64, assetIDs ...int64) {
	t.Helper()
	for _, id := range assetIDs {
		if _, err := d.AddFinding(taskID, 0, "Fixture", "fixture finding", "high", "s", "e", "w", []int64{id}); err != nil {
			t.Fatalf("add finding on asset %d: %v", id, err)
		}
	}
}

func TestAssetParentsAgreeAcrossBuilders(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	newTask := func(name string) *Task {
		t.Helper()
		tk, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}

	// R1: service with domain NULL, host only in the URL, ip NULL. The tree
	// resolves the host from the URL and attaches to the subdomain; the coverage
	// graph used to ignore the host and leave the service floating.
	t.Run("R1 service host only in url", func(t *testing.T) {
		tk := newTask("asset parent r1")
		const root = "r1-parent.test"
		rootID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": root, "root_domain": root})
		subID := seedTreeAsset(t, d, "subdomain", map[string]any{"domain": "svc." + root, "root_domain": root})
		svcID := seedTreeAsset(t, d, "service", map[string]any{
			"url": "ssh://svc." + root, "port": 22, "service_type": "other",
		})
		defer cleanupParentFixtures(d, tk.ID, rootID, subID, svcID)

		mustScope(t, d, tk.ID, "root_domain", root)
		anchorAsset(t, d, tk, svcID)
		addFindings(t, d, tk.ID, svcID)

		assertAssetParent(t, d, tk.ID, svcID, assetKey(subID))
	})

	// R2: service with domain NULL, URL host naming a registered subdomain and an
	// ip that has its own asset. Both builders must prefer the subdomain over the
	// IP.
	t.Run("R2 service subdomain beats ip", func(t *testing.T) {
		tk := newTask("asset parent r2")
		const root = "r2-parent.test"
		const ip = "10.9.8.7"
		rootID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": root, "root_domain": root})
		subID := seedTreeAsset(t, d, "subdomain", map[string]any{"domain": "svc." + root, "root_domain": root})
		ipID := seedTreeAsset(t, d, "ip", map[string]any{"ip": ip})
		svcID := seedTreeAsset(t, d, "service", map[string]any{
			"url": "https://svc." + root, "ip": ip, "port": 443, "service_type": "http",
		})
		defer cleanupParentFixtures(d, tk.ID, rootID, subID, ipID, svcID)

		mustScope(t, d, tk.ID, "root_domain", root)
		mustScope(t, d, tk.ID, "ip", ip)
		addFindings(t, d, tk.ID, svcID)

		assertAssetParent(t, d, tk.ID, svcID, assetKey(subID))
	})

	// R3: service with domain and URL NULL, ip I, no ip asset, but a root_domain
	// asset whose domain is the IP literal. The root is in the tree because it
	// carries a finding too; both builders must attach the service to it.
	t.Run("R3 service ip-literal root", func(t *testing.T) {
		tk := newTask("asset parent r3")
		const ip = "10.5.5.5"
		rootID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": ip, "root_domain": ip})
		svcID := seedTreeAsset(t, d, "service", map[string]any{
			"ip": ip, "port": 445, "service_type": "other", "service_name": "SMB",
		})
		defer cleanupParentFixtures(d, tk.ID, rootID, svcID)

		mustScope(t, d, tk.ID, "root_domain", ip)
		mustScope(t, d, tk.ID, "ip", ip)
		addFindings(t, d, tk.ID, svcID, rootID)

		assertAssetParent(t, d, tk.ID, svcID, assetKey(rootID))
	})

	// R4: endpoint with domain and root_domain NULL, apex host only in the URL.
	// The tree falls back to the root at the host; the coverage graph used to
	// stop at the empty root_domain column.
	t.Run("R4 endpoint apex host only in url", func(t *testing.T) {
		tk := newTask("asset parent r4")
		const root = "r4-parent.test"
		rootID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": root, "root_domain": root})
		epID := seedTreeAsset(t, d, "endpoint", map[string]any{
			"url": "https://" + root + "/legacy", "method": "GET", "port": 443,
		})
		defer cleanupParentFixtures(d, tk.ID, rootID, epID)

		mustScope(t, d, tk.ID, "root_domain", root)
		anchorAsset(t, d, tk, epID)
		addFindings(t, d, tk.ID, epID, rootID)

		assertAssetParent(t, d, tk.ID, epID, assetKey(rootID))
	})

	// N1: apex service and apex endpoint, fully populated, with only a leaf
	// finding. The ancestor backfill must load the root_domain so both nest under
	// it instead of floating at the top of the tree.
	t.Run("N1 apex service and endpoint nest under root", func(t *testing.T) {
		tk := newTask("asset parent n1")
		const svcHost = "127.0.0.1"
		const epHost = "127.0.0.2"
		rootSvcID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": svcHost, "root_domain": svcHost})
		svcID := seedTreeAsset(t, d, "service", map[string]any{
			"domain": svcHost, "root_domain": svcHost, "url": "http://" + svcHost + ":8080",
			"port": 8080, "service_type": "http",
		})
		rootEpID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": epHost, "root_domain": epHost})
		epID := seedTreeAsset(t, d, "endpoint", map[string]any{
			"domain": epHost, "root_domain": epHost, "url": "http://" + epHost + ":9090/apex",
			"method": "GET", "port": 9090,
		})
		defer cleanupParentFixtures(d, tk.ID, rootSvcID, svcID, rootEpID, epID)

		mustScope(t, d, tk.ID, "root_domain", svcHost)
		mustScope(t, d, tk.ID, "root_domain", epHost)
		addFindings(t, d, tk.ID, svcID, epID)

		assertAssetParent(t, d, tk.ID, svcID, assetKey(rootSvcID))
		assertAssetParent(t, d, tk.ID, epID, assetKey(rootEpID))
	})
}
