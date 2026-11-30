package controller

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Jetvac/wdtt-router/internal/auth"
	"github.com/Jetvac/wdtt-router/internal/spec"
)

type syncReply struct {
	Events []struct {
		ID   int64  `json:"id"`
		Text string `json:"text"`
	} `json:"events"`
	Last int64 `json:"last"`
}

// botSyncAs asks /api/bot/sync as the bot does.
func botSyncAs(t *testing.T, a *App, after int64, fresh bool) syncReply {
	t.Helper()
	q := "/api/bot/sync?after=" + strconv.FormatInt(after, 10)
	if fresh {
		q += "&fresh=1"
	}
	w := httptest.NewRecorder()
	a.botSync(w, httptest.NewRequest("GET", q, nil))
	var r syncReply
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func texts(r syncReply) string {
	var out []string
	for _, e := range r.Events {
		out = append(out, e.Text)
	}
	return strings.Join(out, ",")
}

func queueOf(t *testing.T, a *App) (bool, int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	a.getBotQueue(w, httptest.NewRequest("GET", "/api/bot/queue", nil), auth.Session{Username: "admin"})
	var q struct {
		Known bool    `json:"known"`
		Total int     `json:"total"`
		Items []Event `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &q); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range q.Items {
		out = append(out, e.Text)
	}
	return q.Known, q.Total, strings.Join(out, ",")
}

func TestBotQueue(t *testing.T) {
	a := testApp(t)
	ids := map[string]int64{}
	for _, name := range []string{"e1", "e2", "e3", "e4", "e5"} {
		a.event(EventServer, "%s", name)
		ids[name] = a.maxEventID()
	}
	if known, _, _ := queueOf(t, a); known {
		t.Fatal("a bot that never ran has no known queue")
	}
	// The bot synced up to e2 and was turned off: e3..e5 wait for it.
	_ = botSyncAs(t, a, ids["e2"], false)
	_ = a.Store.SetSetting("bot_node", "0")
	if known, total, list := queueOf(t, a); !known || total != 3 || list != "e3,e4,e5" {
		t.Fatalf("queue: %v %d %q", known, total, list)
	}

	// Dropping one message: neither the queue nor the bot gets it.
	w := httptest.NewRecorder()
	a.skipBotQueue(w, httptest.NewRequest("POST", "/api/bot/queue/skip", strings.NewReader(`{"ids":[`+strconv.FormatInt(ids["e4"], 10)+`]}`)), auth.Session{Username: "admin"})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if _, total, list := queueOf(t, a); total != 2 || list != "e3,e5" {
		t.Fatalf("after a drop: %d %q", total, list)
	}
	if r := botSyncAs(t, a, ids["e2"], false); texts(r) != "e3,e5" || r.Last != ids["e5"] {
		t.Fatalf("sync: %q last %d", texts(r), r.Last)
	}

	// Clearing: whatever the bot's bookmark, nothing old goes out.
	a.clearBotQueue(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/bot/queue/clear", nil), auth.Session{Username: "admin"})
	if _, total, _ := queueOf(t, a); total != 0 {
		t.Fatalf("after clearing: %d", total)
	}
	if r := botSyncAs(t, a, ids["e1"], false); len(r.Events) != 0 || r.Last != ids["e5"] {
		t.Fatalf("sync after clearing: %q last %d", texts(r), r.Last)
	}
	a.event(EventChain, "new")
	if r := botSyncAs(t, a, ids["e1"], false); texts(r) != "new" {
		t.Fatalf("a new event after clearing: %q", texts(r))
	}

	// A bot starting fresh gets nothing old and jumps to the newest event.
	if r := botSyncAs(t, a, 0, true); len(r.Events) != 0 || r.Last != a.maxEventID() {
		t.Fatalf("fresh: %q last %d", texts(r), r.Last)
	}
}

// Many events of a muted kind must not stall the bot short of the next one
// it wants.
func TestBotSyncPastMutedEvents(t *testing.T) {
	a := testApp(t)
	_ = a.Store.SetSetting("bot_alerts", `{"servers":false,"chain":true,"wdtt":true,"security":true,"jobs":true}`)
	for i := 0; i < 60; i++ {
		a.event(EventServer, "muted %d", i)
	}
	a.event(EventChain, "wanted")
	after := int64(0)
	var got []string
	for i := 0; i < 3 && len(got) == 0; i++ {
		r := botSyncAs(t, a, after, false)
		if s := texts(r); s != "" {
			got = append(got, s)
		}
		after = r.Last
	}
	if strings.Join(got, ",") != "wanted" {
		t.Fatalf("got %q", got)
	}
}

// The queue follows the bookmark the agent reports from the bot's server.
func TestBotQueueFromBookmark(t *testing.T) {
	a := testApp(t)
	x := addNode(t, a, "exit", "100.96.0.3", 32000)
	for _, name := range []string{"a", "b", "c"} {
		a.event(EventServer, "%s", name)
	}
	b := a.maxEventID() - 1 // the bot sent "a" and "b" here
	st, _ := json.Marshal(spec.Status{Features: []string{spec.FeatureBotBookmark}, BotCursor: &b})
	_, _ = a.Store.DB.Exec(`UPDATE nodes SET status_json=? WHERE id=?`, string(st), x)
	if known, total, list := queueOf(t, a); !known || total != 1 || list != "c" {
		t.Fatalf("bookmark: %v %d %q", known, total, list)
	}
	// Moved to a server where it never ran: it starts fresh, nothing is due.
	st, _ = json.Marshal(spec.Status{Features: []string{spec.FeatureBotBookmark}})
	_, _ = a.Store.DB.Exec(`UPDATE nodes SET status_json=? WHERE id=?`, string(st), x)
	_ = a.Store.SetSetting("bot_node", strconv.FormatInt(x, 10))
	if known, total, _ := queueOf(t, a); !known || total != 0 {
		t.Fatalf("fresh server: %v %d", known, total)
	}
}
