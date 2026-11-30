package controller

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Jetvac/wdtt-router/internal/auth"
	"github.com/Jetvac/wdtt-router/internal/spec"
)

// The Mesh client (warp-svc) leaks memory; every server with Mesh restarts
// it once a day at the time set here, in the panel server's time zone.
// Setting "mesh_restart": "HH:MM", or "off"; unset means the default.

const meshRestartDefault = "00:00"

var reHM = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// meshRestartTime is "HH:MM", or "" when the planned restart is off.
func (a *App) meshRestartTime() string {
	v := a.Store.Setting("mesh_restart", "")
	switch {
	case v == "off":
		return ""
	case reHM.MatchString(v):
		return v
	}
	return meshRestartDefault
}

// meshRestartAt is the spec value: the time and the panel's time zone.
func (a *App) meshRestartAt() string {
	t := a.meshRestartTime()
	if t == "" {
		return ""
	}
	at := t + " " + panelZone()
	if !spec.ValidRestartAt(at) {
		return t + " UTC"
	}
	return at
}

// panelZone is the IANA name of this server's time zone ("UTC" if unknown).
func panelZone() string {
	if tz := strings.TrimPrefix(os.Getenv("TZ"), ":"); tz != "" && !strings.HasPrefix(tz, "/") {
		return tz
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if _, zone, ok := strings.Cut(filepath.ToSlash(target), "zoneinfo/"); ok && zone != "" {
			return zone
		}
	}
	if b, err := os.ReadFile("/etc/timezone"); err == nil {
		if z := strings.TrimSpace(string(b)); z != "" {
			return z
		}
	}
	return "UTC"
}

// putMeshRestart saves the planned restart time and applies it everywhere.
func (a *App) putMeshRestart(w http.ResponseWriter, r *http.Request, s auth.Session) {
	var body struct {
		At string `json:"at"` // "HH:MM", "" turns it off
	}
	if !decode(w, r, &body) {
		return
	}
	v := strings.TrimSpace(body.At)
	switch {
	case v == "":
		v = "off"
	case !reHM.MatchString(v):
		apiError(w, 400, "время — в виде ЧЧ:ММ, например 00:00")
		return
	}
	_ = a.Store.SetSetting("mesh_restart", v)
	a.audit(r, s, "mesh.restart", v)
	a.applyAll(w, r, s)
}
