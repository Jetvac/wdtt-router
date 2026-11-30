package agent

import (
	"strings"
	"testing"
)

func TestWarpRestartCalendar(t *testing.T) {
	known := func(z string) bool { return z == "Europe/Moscow" }
	if got := warpRestartCalendar("00:00 Europe/Moscow", known); got != "*-*-* 00:00:00 Europe/Moscow" {
		t.Fatal(got)
	}
	// A zone the server has no data for: the server's own time.
	if got := warpRestartCalendar("03:30 Asia/Unknown", known); got != "*-*-* 03:30:00" {
		t.Fatal(got)
	}
	text := warpRestartTimerText("*-*-* 00:00:00 Europe/Moscow")
	if !strings.Contains(text, "OnCalendar=*-*-* 00:00:00 Europe/Moscow\n") || !strings.Contains(text, "WantedBy=timers.target") {
		t.Fatal(text)
	}
	if !strings.Contains(warpRestartServiceText, "systemctl restart warp-svc.service") {
		t.Fatal(warpRestartServiceText)
	}
}
