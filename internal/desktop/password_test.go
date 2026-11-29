package desktop

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeSSH is an SSH server for root with a password and authorized keys.
// It runs no commands: it records them, and the app's "add my key" command
// authorizes the app's key, as on a real server.
type fakeSSH struct {
	host    string
	port    int
	hostKey string
	app     ssh.PublicKey

	mu       sync.Mutex
	password string
	keys     map[string]bool
	cmds     []string
}

func newFakeSSH(t *testing.T, password string, app ssh.PublicKey) *fakeSSH {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSSH{password: password, keys: map[string]bool{}, app: app,
		hostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if c.User() == "root" && string(pw) == f.password {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if c.User() == "root" && f.keys[string(k.Marshal())] {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.host = "127.0.0.1"
	f.port = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(nc, cfg)
		}
	}()
	return f
}

func (f *fakeSSH) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	defer nc.Close()
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, chReqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range chReqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &p)
				_ = req.Reply(true, nil)
				_, _ = ch.Write([]byte(f.exec(p.Command)))
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}

func (f *fakeSSH) exec(cmd string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)
	app := base64.StdEncoding.EncodeToString(f.app.Marshal())
	if strings.Contains(cmd, ">> ~/.ssh/authorized_keys") && strings.Contains(cmd, app) {
		f.keys[string(f.app.Marshal())] = true
	}
	if cmd == detectScript { // a server with a running panel
		return "uid=0\nos=Debian GNU/Linux 12\nosid=debian \nversion=v1.6.3\ndesktop=1\nunit=1\nactive=active\n"
	}
	return ""
}

// wipe empties root's authorized_keys, as a provider's leftover script does.
func (f *fakeSSH) wipe() {
	f.mu.Lock()
	f.keys = map[string]bool{}
	f.mu.Unlock()
}

func (f *fakeSSH) knowsApp() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys[string(f.app.Marshal())]
}

func (f *fakeSSH) setPassword(p string) {
	f.mu.Lock()
	f.password = p
	f.mu.Unlock()
}

func testServerApp(t *testing.T) (*App, *fakeSSH, Server) {
	t.Helper()
	a, err := New(t.TempDir(), fstest.MapFS{"launcher.html": {Data: []byte("<html></html>")}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeSSH(t, "right horse battery", a.store.Signer().PublicKey())
	srv, err := a.store.Update("s1", func(s *Server) {
		*s = Server{ID: "s1", Name: "entry", Host: f.host, Port: f.port, User: "root", HostKey: f.hostKey}
	})
	if err != nil {
		t.Fatal(err)
	}
	return a, f, srv
}

func TestSavedPasswordPutsKeyBack(t *testing.T) {
	a, f, srv := testServerApp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Without a saved password a lost key is the user's business, as before.
	if _, err := a.dialServer(ctx, srv); !errors.Is(err, errAuth) {
		t.Fatalf("no key, no password: %v", err)
	}
	if err := a.rememberPassword(ctx, srv, "wrong"); err == nil {
		t.Fatal("a wrong password was saved")
	}
	if _, ok := a.store.Password(srv.ID); ok {
		t.Fatal("a wrong password was kept")
	}
	if err := a.rememberPassword(ctx, srv, "right horse battery"); err != nil {
		t.Fatal(err)
	}
	if p, ok := a.store.Password(srv.ID); !ok || p != "right horse battery" {
		t.Fatalf("saved %q %v", p, ok)
	}
	if !f.knowsApp() {
		t.Fatal("checking the password did not put the key on the server")
	}
	b, _ := os.ReadFile(filepath.Join(a.store.Dir(), "servers.json"))
	if bytes.Contains(b, []byte("right horse battery")) {
		t.Fatal("the password is stored in clear text")
	}

	// The provider's script wipes the keys: the app logs in with the
	// password and puts its key back.
	f.wipe()
	cl, err := a.dialServer(ctx, srv)
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()
	if !f.knowsApp() {
		t.Fatal("the key was not put back")
	}
	if s, _ := a.store.Get(srv.ID); s.KeyRestored != 1 || s.KeyRestoredAt == "" {
		t.Fatalf("restore not counted: %+v", s)
	}
	// With the key back, the next login needs no password.
	if cl, _, err := dial(ctx, srv, a.store.Signer(), nil); err != nil {
		t.Fatal(err)
	} else {
		cl.Close()
	}

	// The password changed meanwhile: a clear error, not a request loop.
	f.wipe()
	f.setPassword("another one entirely")
	if _, err := a.dialServer(ctx, srv); !errors.Is(err, errSavedPassword) {
		t.Fatalf("changed password: %v", err)
	}
}

func TestAddServerRememberToggle(t *testing.T) {
	a, f, srv := testServerApp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	add := func(login *Login, remember bool) (checkResult, error) {
		s := Server{Host: srv.Host, Port: srv.Port, User: "root", Name: srv.Host}
		res, err := a.addServer(ctx, &op{}, s, login, remember)
		if err != nil {
			return checkResult{}, err
		}
		return res.(checkResult), nil
	}
	if _, err := add(nil, true); err == nil {
		t.Fatal("remember without a password")
	}
	// The key already works here, so only a password-only login proves the
	// password: a wrong one is not saved.
	_ = f.exec("echo " + base64.StdEncoding.EncodeToString(f.app.Marshal()) + " >> ~/.ssh/authorized_keys")
	if _, err := add(&Login{Password: "wrong"}, true); err == nil {
		t.Fatal("a wrong password was accepted because the key let the app in")
	}
	if _, err := add(&Login{Password: "right horse battery"}, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.store.Password(srv.ID); !ok {
		t.Fatal("not saved")
	}
	// Re-adding after the key was wiped, without typing the password: the
	// saved one is used and kept.
	f.wipe()
	if res, err := add(nil, false); err != nil || res.State != stateReady {
		t.Fatalf("re-add with the saved password: %+v %v", res, err)
	}
	if _, ok := a.store.Password(srv.ID); !ok || !f.knowsApp() {
		t.Fatal("the saved password was dropped or the key not put back")
	}
	// Typing the password with the toggle off forgets the saved one.
	if _, err := add(&Login{Password: "right horse battery"}, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.store.Password(srv.ID); ok {
		t.Fatal("the toggle off did not forget the password")
	}
}

// The window learns that a password is saved, never the password.
func TestStateHidesPassword(t *testing.T) {
	a, _, srv := testServerApp(t)
	if err := a.store.SavePassword(srv.ID, "right horse battery"); err != nil {
		t.Fatal(err)
	}
	l, _, err := a.Listen()
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	r := httptest.NewRequest("GET", "/_app/api/state", nil)
	r.Host = strings.TrimPrefix(a.Base(), "http://")
	r.AddCookie(&http.Cookie{Name: "wdtt_app", Value: a.secret})
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `"password_saved":true`) || strings.Contains(body, "sealed") {
		t.Fatalf("state: %d %s", w.Code, body)
	}
}
