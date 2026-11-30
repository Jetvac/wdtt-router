package controller

import (
	"testing"

	"github.com/Jetvac/wdtt-router/internal/spec"
)

func TestMeshRestartSetting(t *testing.T) {
	t.Setenv("TZ", "Europe/Moscow")
	a := testApp(t)
	x := addNode(t, a, "exit", "100.96.0.3", 32000)
	if a.meshRestartTime() != "00:00" || a.meshRestartAt() != "00:00 Europe/Moscow" {
		t.Fatalf("default: %q %q", a.meshRestartTime(), a.meshRestartAt())
	}
	plans, err := a.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if p := plans[x]; p == nil || p.Mesh.RestartAt != "00:00 Europe/Moscow" || p.Validate() != nil {
		t.Fatalf("plan: %+v", plans[x])
	}
	_ = a.Store.SetSetting("mesh_restart", "04:30")
	if a.meshRestartAt() != "04:30 Europe/Moscow" {
		t.Fatal(a.meshRestartAt())
	}
	_ = a.Store.SetSetting("mesh_restart", "off")
	plans, _ = a.Plan()
	if a.meshRestartTime() != "" || plans[x].Mesh.RestartAt != "" {
		t.Fatal("off is not off")
	}
	_ = a.Store.SetSetting("mesh_restart", "25:00") // a broken value: the default
	if a.meshRestartTime() != "00:00" {
		t.Fatal(a.meshRestartTime())
	}
	for v, ok := range map[string]bool{"": true, "00:00 UTC": true, "23:59 America/Argentina/Buenos_Aires": true, "24:00 UTC": false, "00:00": false, "00:00 Europe/Moscow; reboot": false, "0:00 UTC": false} {
		if spec.ValidRestartAt(v) != ok {
			t.Errorf("%q: valid=%v", v, !ok)
		}
	}
}
