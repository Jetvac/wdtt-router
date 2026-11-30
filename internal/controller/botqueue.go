package controller

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/Jetvac/wdtt-router/internal/auth"
	"github.com/Jetvac/wdtt-router/internal/spec"
)

// The bot sends the panel's events past its own bookmark, a file on the
// server it runs on. Turned off for a while and on again, it sends all that
// piled up meanwhile, and the chat gets spammed. The queue is what it would
// send next: the owner sees it in the panel and drops what should not go
// out. The panel enforces the drops itself, in /api/bot/sync, whichever
// server the bot runs on and whatever its bookmark says.
//
// Settings: "bot_cursor" — where the bot last synced from; "bot_skip_to" —
// everything up to this event is dropped. Table bot_skip — single drops.

const botQueueShown = 300

func (a *App) settingInt(key string) (int64, bool) {
	v := a.Store.Setting(key, "")
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}

func (a *App) botSkipTo() int64 {
	n, _ := a.settingInt("bot_skip_to")
	return n
}

func (a *App) maxEventID() int64 {
	var last int64
	_ = a.Store.DB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM events`).Scan(&last)
	return last
}

// botCursor is where the bot will continue from: the bookmark file on the
// server it runs on (or ran on, when it is off), or its last sync.
func (a *App) botCursor() (int64, bool) {
	cur, known := a.settingInt("bot_cursor")
	nodes, _ := a.nodes()
	bn := a.botNodeID()
	for _, n := range nodes {
		c := n.Status.BotCursor
		if c == nil || (bn != 0 && n.ID != bn) {
			continue
		}
		if !known || *c > cur {
			cur, known = *c, true
		}
	}
	// On a server with no bookmark yet the bot starts fresh and sends
	// nothing old.
	if !known && bn != 0 {
		for _, n := range nodes {
			if n.ID == bn && n.Status.BotCursor == nil && slices.Contains(n.Status.Features, spec.FeatureBotBookmark) {
				return a.maxEventID(), true
			}
		}
	}
	return cur, known
}

func (a *App) botSkipped(after int64) map[int64]bool {
	out := map[int64]bool{}
	rows, err := a.Store.DB.Query(`SELECT event_id FROM bot_skip WHERE event_id > ?`, after)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out
}

// botPending lists the events the bot would send after an event, oldest
// first, up to limit, and how many there are in all.
func (a *App) botPending(after int64, limit int) ([]Event, int) {
	al := a.botAlerts()
	skip := a.botSkipped(after)
	rows, err := a.Store.DB.Query(`SELECT id,at,kind,text FROM events WHERE id > ? ORDER BY id`, after)
	if err != nil {
		return nil, 0
	}
	defer rows.Close()
	out := []Event{}
	total := 0
	for rows.Next() {
		var e Event
		if rows.Scan(&e.ID, &e.At, &e.Kind, &e.Text) != nil || !al.wants(e.Kind) || skip[e.ID] {
			continue
		}
		total++
		if len(out) < limit {
			out = append(out, e)
		}
	}
	return out, total
}

func (a *App) getBotQueue(w http.ResponseWriter, r *http.Request, s auth.Session) {
	cur, known := a.botCursor()
	out := map[string]any{"known": known, "running": a.botNodeID() != 0, "total": 0, "items": []Event{}}
	if known {
		items, total := a.botPending(max(cur, a.botSkipTo()), botQueueShown)
		out["items"], out["total"] = items, total
	}
	writeJSON(w, 200, out)
}

// skipBotQueue drops chosen messages from the queue.
func (a *App) skipBotQueue(w http.ResponseWriter, r *http.Request, s auth.Session) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 1000 {
		apiError(w, 400, "выберите от 1 до 1000 сообщений")
		return
	}
	tx, err := a.Store.DB.Begin()
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	for _, id := range body.IDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO bot_skip(event_id) VALUES(?)`, id); err != nil {
			apiError(w, 500, err.Error())
			return
		}
	}
	if err := tx.Commit(); err != nil {
		apiError(w, 500, err.Error())
		return
	}
	a.audit(r, s, "bot.queue.skip", strconv.Itoa(len(body.IDs)))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// clearBotQueue drops everything that happened so far.
func (a *App) clearBotQueue(w http.ResponseWriter, r *http.Request, s auth.Session) {
	last := a.maxEventID()
	_ = a.Store.SetSetting("bot_skip_to", strconv.FormatInt(last, 10))
	_, _ = a.Store.DB.Exec(`DELETE FROM bot_skip WHERE event_id <= ?`, last)
	a.audit(r, s, "bot.queue.clear", strconv.FormatInt(last, 10))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// noteBotCursor remembers where the bot syncs from (written on change only).
func (a *App) noteBotCursor(after int64) {
	v := strconv.FormatInt(after, 10)
	if a.Store.Setting("bot_cursor", "") != v {
		_ = a.Store.SetSetting("bot_cursor", v)
	}
}
