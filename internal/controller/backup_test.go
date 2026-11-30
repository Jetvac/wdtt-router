package controller

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A warp-svc restarted by its memory cap is told once; the first status
// only sets the baseline.
func TestMeshRestartEvent(t *testing.T) {
	a := testApp(t)
	x := addNode(t, a, "exit", "100.96.0.3", 32000)
	n, err := a.node(x)
	if err != nil {
		t.Fatal(err)
	}
	for _, restarts := range []int{2, 2, 3, 3} {
		n.Status.MeshRestarts = restarts
		a.observe(context.Background(), n, nil)
	}
	var texts []string
	for _, e := range a.recentEvents(20) {
		texts = append(texts, e.Text)
	}
	if all := strings.Join(texts, "\n"); strings.Count(all, "Mesh-клиент (warp-svc) на сервере exit перезапущен") != 1 {
		t.Fatalf("events:\n%s", all)
	}
}

// The diagnostics show when a server stopped answering the panel.
func TestStatusGaps(t *testing.T) {
	a := testApp(t)
	x := addNode(t, a, "exit", "100.96.0.3", 32000)
	since := time.Date(2026, 11, 30, 6, 0, 0, 0, time.UTC)
	// Answers every minute, except 07:13–07:20 UTC.
	for m := 0; m < 120; m++ {
		at := since.Add(time.Duration(m) * time.Minute)
		if at.After(since.Add(73*time.Minute)) && at.Before(since.Add(80*time.Minute)) {
			continue
		}
		if _, err := a.Store.DB.Exec(`INSERT INTO metrics(node_id,at) VALUES(?,?)`, x, at.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := a.nodes()
	if err != nil {
		t.Fatal(err)
	}
	got := a.statusGaps(nodes, since)
	if !strings.Contains(got, "exit: 114 answers, 1 gaps, 420 s in gaps") || !strings.Contains(got, "11-30 07:13:00 – 07:20:00  (420 s)") {
		t.Fatalf("gaps:\n%s", got)
	}
}
