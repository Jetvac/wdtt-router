package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Cloudflare's Mesh client leaks memory on long runs. On an entry with
// 891 MB of memory, 13 days took warp-svc to about 1 GB (437 MB in memory,
// 564 MB in swap): its main loop hung in swap, Mesh dropped every two
// minutes from then on, and the half-open Xray connections to the next hop
// filled the kernel's connection table, which then dropped every new
// connection (30 Nov 2026). A drop-in caps warp-svc's memory with no swap:
// at the cap the kernel stops it, systemd starts it again, and Mesh is back
// in a few seconds instead of degrading for hours.

const (
	warpUnit   = "warp-svc.service"
	warpDropIn = "/etc/systemd/system/warp-svc.service.d/50-wdtt-router.conf"
)

// warpLimitMB is 40% of the server's memory, from 256 to 768 MB. A fresh
// warp-svc takes about 110 MB.
func warpLimitMB(totalMB int64) int64 { return min(max(totalMB*40/100, 256), 768) }

func warpDropInText(limitMB int64) string {
	return fmt.Sprintf(`# Managed by wdtt-router. warp-svc leaks memory on long runs: at this cap
# the kernel stops it and systemd starts it again (Mesh is back in seconds).
[Service]
MemoryMax=%dM
MemorySwapMax=0
Restart=always
RestartSec=2
`, limitMB)
}

// reconcileWarpLimit installs the cap. A warp-svc already past it is
// restarted first, so the cap does not kill it midway.
func reconcileWarpLimit(ctx context.Context, changed *[]string) error {
	if !unitExists(warpUnit) {
		return nil
	}
	total, _ := memInfo()
	if total <= 0 {
		return nil
	}
	limit := warpLimitMB(total)
	text := warpDropInText(limit)
	if cur, _ := os.ReadFile(warpDropIn); string(cur) == text {
		return nil
	}
	if used := warpMemMB(); used > limit {
		Logf("warp-svc uses %d MB, over the %d MB cap: restarting it", used, limit)
		if err := systemctl(ctx, "restart", warpUnit); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(warpDropIn), 0755); err != nil {
		return err
	}
	if _, err := writeIfChanged(warpDropIn, []byte(text), 0644); err != nil {
		return err
	}
	if err := systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	// The running service gets the cap now, without a restart.
	_ = systemctl(ctx, "set-property", "--runtime", warpUnit, fmt.Sprintf("MemoryMax=%dM", limit), "MemorySwapMax=0")
	*changed = append(*changed, fmt.Sprintf("mesh: warp-svc memory capped at %d MB", limit))
	return nil
}

func removeWarpLimit(ctx context.Context) {
	if removeIfExists(warpDropIn) {
		_ = systemctl(ctx, "daemon-reload")
	}
}

// warpMemMB is warp-svc's memory, in RAM and in swap (0 when it is not running).
func warpMemMB() int64 {
	out, err := exec.Command("pgrep", "-x", "warp-svc").Output()
	if err != nil {
		return 0
	}
	var kb int64
	for _, pid := range strings.Fields(string(out)) {
		b, _ := os.ReadFile("/proc/" + pid + "/status")
		kb += procKB(string(b), "VmRSS:") + procKB(string(b), "VmSwap:")
	}
	return kb / 1024
}

func procKB(status, key string) int64 {
	for _, l := range strings.Split(status, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == key {
			v, _ := strconv.ParseInt(f[1], 10, 64)
			return v
		}
	}
	return 0
}

// warpRestarts counts the times systemd started warp-svc again by itself
// (the cap, or a crash) since it was last started by hand or at boot.
func warpRestarts() int {
	out, _ := exec.Command("systemctl", "show", "-p", "NRestarts", "--value", warpUnit).Output()
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}
