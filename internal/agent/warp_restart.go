package agent

import (
	"context"
	"fmt"
	"strings"
)

// A planned daily restart of the Mesh client keeps its leak small, at an
// hour the owner chooses, so the memory cap (warp_limit.go) rarely has to
// stop it in the middle of the day. Mesh is gone for a few seconds.

const (
	warpRestartService = "wdtt-router-mesh-restart.service"
	warpRestartTimer   = "wdtt-router-mesh-restart.timer"
)

const warpRestartServiceText = `[Unit]
Description=WDTT Router: planned restart of the Mesh client (warp-svc)

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl restart warp-svc.service
`

// warpRestartCalendar turns "00:00 Europe/Moscow" into a systemd calendar
// time. A zone this server's systemd does not know (no tzdata) falls back
// to the server's own time.
func warpRestartCalendar(at string, zoneKnown func(string) bool) string {
	hm, zone, _ := strings.Cut(at, " ")
	cal := "*-*-* " + hm + ":00"
	if zone != "" && zoneKnown(zone) {
		cal += " " + zone
	}
	return cal
}

func warpRestartTimerText(calendar string) string {
	return fmt.Sprintf(`[Unit]
Description=WDTT Router: planned restart of the Mesh client every day

[Timer]
OnCalendar=%s
AccuracySec=1s

[Install]
WantedBy=timers.target
`, calendar)
}

// reconcileWarpRestart installs or removes the daily restart.
func reconcileWarpRestart(ctx context.Context, at string, changed *[]string) error {
	if at == "" || !unitExists(warpUnit) {
		if removeUnit(ctx, warpRestartTimer) {
			removeUnit(ctx, warpRestartService)
			*changed = append(*changed, "mesh: planned restart off")
		}
		return nil
	}
	cal := warpRestartCalendar(at, zoneKnown)
	if _, err := writeIfChanged("/etc/systemd/system/"+warpRestartService, []byte(warpRestartServiceText), 0644); err != nil {
		return err
	}
	ch, err := installUnit(ctx, warpRestartTimer, warpRestartTimerText(cal))
	if err != nil {
		return err
	}
	if ch || unitState(warpRestartTimer) != "active" {
		if err := systemctl(ctx, "restart", warpRestartTimer); err != nil {
			return err
		}
		*changed = append(*changed, "mesh: planned restart at "+cal)
	}
	return nil
}

// zoneKnown tells whether systemd here understands a time zone name.
func zoneKnown(zone string) bool {
	return exists("/usr/share/zoneinfo/" + zone)
}
