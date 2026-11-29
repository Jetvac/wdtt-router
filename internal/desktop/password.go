package desktop

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Some servers lose the app's key: a provider's install script left behind
// on a timer empties root's authorized_keys (the panel finds such jobs and
// warns), and the app then asked for the root password at every start. With
// «Запомнить пароль root» on, the app logs in with the saved password
// instead and puts its key back.

var errSavedPassword = errors.New("сервер не принял ни ключ приложения, ни сохранённый пароль root: пароль сменили или вход по паролю на сервере выключен. Добавьте сервер заново с новым паролем")

// dialServer connects to a saved server with the app's key, falling back
// to the saved root password when the server no longer knows the key.
func (a *App) dialServer(ctx context.Context, srv Server) (*ssh.Client, error) {
	cl, _, err := dial(ctx, srv, a.store.Signer(), nil)
	if !errors.Is(err, errAuth) {
		return cl, err
	}
	pw, ok := a.store.Password(srv.ID)
	if !ok {
		return nil, err
	}
	cl, _, err = dial(ctx, srv, nil, &Login{Password: pw})
	if err != nil {
		if errors.Is(err, errRefused) {
			return nil, errSavedPassword
		}
		return nil, err
	}
	if err := a.putKey(ctx, cl); err != nil {
		// The password session works anyway; the next login uses it again.
		log.Printf("%s: logged in with the saved root password, but could not put the app's key back: %v", srv.Host, err)
		return cl, nil
	}
	log.Printf("%s: the server no longer knew the app's key; logged in with the saved root password and put the key back", srv.Host)
	_, _ = a.store.Update(srv.ID, func(s *Server) {
		s.KeyRestored++
		s.KeyRestoredAt = time.Now().UTC().Format(time.RFC3339)
	})
	return cl, nil
}

// putKey adds the app's key to root's authorized_keys unless it is there.
func (a *App) putKey(ctx context.Context, cl *ssh.Client) error {
	pub := a.store.PublicKey(a.device)
	b64 := strings.Fields(pub)[1]
	cmd := fmt.Sprintf(`umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && (grep -qF %s ~/.ssh/authorized_keys || echo %s >> ~/.ssh/authorized_keys)`, shellQuote(b64), shellQuote(pub))
	_, err := run(ctx, cl, cmd)
	return err
}

// checkPassword logs in with the password alone: the app's key may let it
// in whatever the password is, and a saved password must work by itself.
// The session is used to put the app's key back while it is open.
func (a *App) checkPassword(ctx context.Context, srv Server, password string) error {
	cl, _, err := dial(ctx, srv, nil, &Login{Password: password})
	if err != nil {
		if errors.Is(err, errRefused) {
			return errors.New("сервер не пустил root с этим паролем. Проверьте пароль; если на сервере включён вход только по ключу, запоминать пароль бесполезно")
		}
		return err
	}
	defer cl.Close()
	return a.putKey(ctx, cl)
}

// rememberPassword checks a server's root password and saves it.
func (a *App) rememberPassword(ctx context.Context, srv Server, password string) error {
	if password == "" {
		return errors.New("введите пароль root")
	}
	if err := a.checkPassword(ctx, srv, password); err != nil {
		return err
	}
	if err := a.store.SavePassword(srv.ID, password); err != nil {
		return err
	}
	log.Printf("%s: root password saved", srv.Host)
	return nil
}
