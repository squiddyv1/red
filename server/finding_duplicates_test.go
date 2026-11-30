package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingDuplicateHandlersListAndConsolidate(t *testing.T) {
	s, first, request := trafficEvidenceServer(t)
	stored, err := s.m.pg.GetFinding(first.FindingID)
	if err != nil || stored == nil || stored.TaskID == nil {
		t.Fatalf("first finding: %+v %v", stored, err)
	}
	taskID := *stored.TaskID
	task, ok := s.m.Task(i64s(taskID))
	if !ok || task == nil {
		t.Fatal("task not found")
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID) })

	second, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:        taskID,
		ExplorationID: task.ExpID,
		Worker:        "test",
		VulnClass:     "TEST",
		Name:          "Evidence API duplicate",
		Severity:      db.SeverityHigh,
		Summary:       "bound evidence duplicate",
		Evidence:      "second proof",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.DuplicateReview == nil {
		t.Fatal("second finding did not create a duplicate review")
	}

	response := request("GET", fmt.Sprintf("/api/exploration/findings/duplicates?task_id=%d", taskID), "")
	if response.Code != 200 {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	var list struct {
		Items []struct {
			ID        string     `json:"id"`
			Score     float64    `json:"score"`
			Primary   FindingDTO `json:"primary"`
			Duplicate FindingDTO `json:"duplicate"`
		} `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("items=%d body=%s", len(list.Items), response.Body.String())
	}
	item := list.Items[0]
	if item.Primary.FindingID != i64s(first.FindingID) || item.Duplicate.FindingID != i64s(second.FindingID) || item.Score < db.FindingDuplicateScoreThreshold {
		t.Fatalf("item=%+v", item)
	}

	response = request("POST", "/api/exploration/findings/duplicates/"+item.ID+"/resolve", `{"action":"consolidate"}`)
	if response.Code != 200 {
		t.Fatalf("resolve status=%d body=%s", response.Code, response.Body.String())
	}
	var resolved struct {
		Resolved         bool   `json:"resolved"`
		Action           string `json:"action"`
		PrimaryFindingID string `json:"primary_finding_id"`
		RemovedFindingID string `json:"removed_finding_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &resolved); err != nil {
		t.Fatal(err)
	}
	if !resolved.Resolved || resolved.Action != "consolidate" || resolved.PrimaryFindingID != i64s(first.FindingID) || resolved.RemovedFindingID != i64s(second.FindingID) {
		t.Fatalf("resolved=%+v", resolved)
	}
	if gone, err := s.m.pg.GetFinding(second.FindingID); err != nil || gone != nil {
		t.Fatalf("duplicate row still present: %+v %v", gone, err)
	}

	response = request("GET", fmt.Sprintf("/api/exploration/findings/duplicates?task_id=%d", taskID), "")
	if response.Code != 200 {
		t.Fatalf("list after resolve status=%d body=%s", response.Code, response.Body.String())
	}
	list.Items = nil
	if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 0 {
		t.Fatalf("pending reviews after consolidate=%d", len(list.Items))
	}

	response = request("POST", "/api/exploration/findings/duplicates/999999/resolve", `{"action":"invalid"}`)
	if response.Code != 400 {
		t.Fatalf("bad action status=%d body=%s", response.Code, response.Body.String())
	}
	response = request("POST", "/api/exploration/findings/duplicates/999999/resolve", `{"action":"keep"}`)
	if response.Code != 404 {
		t.Fatalf("unknown review status=%d body=%s", response.Code, response.Body.String())
	}
}
