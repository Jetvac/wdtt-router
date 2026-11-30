package agent

import (
	"strings"
	"testing"
)

func TestWarpLimit(t *testing.T) {
	for _, c := range []struct{ total, want int64 }{
		{891, 356}, // the entry of 30 Nov 2026: warp-svc had reached ~1 GB
		{512, 256},
		{2048, 768},
		{16384, 768},
	} {
		if got := warpLimitMB(c.total); got != c.want {
			t.Errorf("%d MB of memory: cap %d MB, want %d", c.total, got, c.want)
		}
	}
	text := warpDropInText(356)
	for _, want := range []string{"[Service]", "MemoryMax=356M", "MemorySwapMax=0", "Restart=always"} {
		if !strings.Contains(text, want) {
			t.Errorf("drop-in lacks %q:\n%s", want, text)
		}
	}
	status := "Name:\twarp-svc\nVmRSS:\t  437000 kB\nVmSwap:\t  563840 kB\n"
	if procKB(status, "VmRSS:")+procKB(status, "VmSwap:") != 1000840 || procKB(status, "VmPeak:") != 0 {
		t.Fatal("reading /proc status")
	}
}
