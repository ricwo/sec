package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/webui"
)

const (
	uiIdle       = 30 * time.Minute // without use, `sec ui` exits
	uiClearAfter = 30 * time.Second // how long a copied value stays on the clipboard
)

// cmdUI serves a page to manage secrets in a browser on this machine.
//
// No secret value passes through the page or this process. Copying a value and
// storing one from the clipboard are done by short-lived `sec ui --copy` and
// `sec ui --paste` processes (see webui_clipboard.go), which ask the daemon the
// way `sec get` and `sec add` do.
func cmdUI(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, append(metaFlags, flag{long: "no-open"}, flag{long: "clear-after", value: true},
		flag{long: "copy", value: true}, flag{long: "paste", value: true}, flag{long: "peek"},
		flag{long: "chars", value: true}, flag{long: "replace"})...)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return errors.New("usage: sec ui [--no-open] [--clear-after 30s]")
	}
	clearAfter := uiClearAfter
	if s := p.str("clear-after"); s != nil {
		if clearAfter, err = time.ParseDuration(*s); err != nil || clearAfter <= 0 {
			return fmt.Errorf("bad --clear-after %q: use a positive duration such as 30s", *s)
		}
	}
	switch {
	case p.has("copy"):
		return uiCopy(d, *p.str("copy"), clearAfter)
	case p.has("paste"):
		return uiPaste(d, p)
	case p.has("peek"):
		return uiPeek()
	}
	// Also starts the daemon, and says so now if there is no store.
	if _, err := client.Do(d, &proto.Request{Op: proto.OpStatus}); err != nil {
		return err
	}
	// Only on this machine, and IPv4 only, so the Host header has one valid form.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	s := newUIServer(ctx, d, ln.Addr().String(), uiIdle, clearAfter)
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	go s.watchIdle(stop)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	// The token is in the fragment, which browsers do not send to servers, and
	// works once.
	link := "http://" + s.host + "/#" + s.token
	if p.has("no-open") || !openBrowser(link) {
		say("Open this link in a browser on this machine. It works once:")
		fmt.Println(link)
	} else {
		say("Opened sec in your browser %s", dim("(http://"+s.host+")"))
	}
	say(dim("Ctrl-C stops it, and so does half an hour without use."))
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	s.children.Wait()
	return nil
}

// openBrowser opens link in the default browser, if there is a desktop. Some
// openers run the browser itself and last as long as it does, so one that has
// not failed after a moment counts as having worked.
func openBrowser(link string) bool {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "darwin":
		cmd = exec.Command("/usr/bin/open", link)
	case os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "":
		cmd = exec.Command("xdg-open", link)
		// Not in this terminal's session, so Ctrl-C does not reach the browser.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	default:
		return false
	}
	if cmd.Start() != nil {
		return false
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(2 * time.Second):
		return true
	}
}

// uiServer serves the page and its API.
//
// Any program on this machine, and any website open in the browser, can reach
// the port. So the API takes requests only for this exact host (a website cannot
// rebind a name to it), only from this page (Origin), and only with the session
// key in a header. There is no cookie: browsers send those to every port of
// 127.0.0.1. The session key is given once, for the token in the link.
type uiServer struct {
	ctx        context.Context // done when the server stops
	dirs       paths.Dirs
	host       string
	idle       time.Duration
	clearAfter time.Duration
	files      fs.FS
	// children are the copy processes that have yet to clear the clipboard. They
	// do so at once when ctx is done.
	children sync.WaitGroup

	mu      sync.Mutex
	token   string // empty once used
	session string
	used    time.Time
}

func newUIServer(ctx context.Context, d paths.Dirs, host string, idle, clearAfter time.Duration) *uiServer {
	return &uiServer{
		ctx: ctx, dirs: d, host: host, idle: idle, clearAfter: clearAfter,
		files: webui.Files(), token: randomKey(), used: time.Now(),
	}
}

func randomKey() string {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// watchIdle calls stop once nobody has used the page for s.idle.
func (s *uiServer) watchIdle(stop func()) {
	for {
		s.mu.Lock()
		left := s.idle - time.Since(s.used)
		s.mu.Unlock()
		if left <= 0 {
			say("Not used for a while; stopped.")
			stop()
			return
		}
		time.Sleep(left)
	}
}

const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; " +
	"font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func (s *uiServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin") // stricter ones can make browsers send Origin: null
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	if r.Host != s.host {
		http.Error(w, "wrong host", http.StatusForbidden)
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/api/"); ok {
		s.api(w, r, name)
		return
	}
	s.file(w, r)
}

func (s *uiServer) file(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	b, err := fs.ReadFile(s.files, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ct := mime.TypeByExtension(path.Ext(name))
	if path.Ext(name) == ".woff2" {
		ct = "font/woff2" // not in every system's table
	}
	w.Header().Set("Content-Type", ct)
	w.Write(b)
}

// uiError is a failed API call. Code is sec's exit code for the same failure.
type uiError struct {
	Error string `json:"error"`
	Code  int    `json:"code"`
}

func (s *uiServer) api(w http.ResponseWriter, r *http.Request, name string) {
	refuse := func(status int, msg string) { reply(w, status, uiError{msg, 1}) }
	if r.Method != http.MethodPost {
		refuse(http.StatusMethodNotAllowed, "use POST")
		return
	}
	if r.Header.Get("Origin") != "http://"+s.host {
		refuse(http.StatusForbidden, "this request did not come from sec's own page")
		return
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		refuse(http.StatusUnsupportedMediaType, "use application/json")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	if name == "session" {
		s.startSession(w, body)
		return
	}
	if !s.allowed(r) {
		refuse(http.StatusUnauthorized, "this page's session has ended.")
		return
	}
	handle, ok := uiHandlers[name]
	if !ok {
		refuse(http.StatusNotFound, "no such request")
		return
	}
	if name != "status" { // which the page asks for by itself
		s.mu.Lock()
		s.used = time.Now()
		s.mu.Unlock()
	}
	var req uiRequest
	if err := json.Unmarshal(body, &req); err != nil {
		refuse(http.StatusBadRequest, "bad request")
		return
	}
	out, err := handle(s, &req)
	if err != nil {
		msg, code := failure(err)
		status := http.StatusUnprocessableEntity
		var changed *errChanged
		if errors.As(err, &changed) {
			status = http.StatusConflict
		}
		reply(w, status, uiError{msg, code})
		return
	}
	reply(w, http.StatusOK, out)
}

// startSession exchanges the link's token for a session key, once.
func (s *uiServer) startSession(w http.ResponseWriter, body []byte) {
	var req struct {
		Token string `json:"token"`
	}
	json.Unmarshal(body, &req)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == "" || subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.token)) != 1 {
		if s.token == "" && req.Token != "" {
			say(yellow("sec: the link was opened a second time and refused. If you did not open it twice, something else did: press Ctrl-C and run `sec ui` again"))
		}
		reply(w, http.StatusUnauthorized, uiError{"this link was already used.", 1})
		return
	}
	s.token, s.session, s.used = "", randomKey(), time.Now()
	reply(w, http.StatusOK, map[string]string{"session": s.session})
}

func (s *uiServer) allowed(r *http.Request) bool {
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	return ok && s.session != "" && subtle.ConstantTimeCompare([]byte(key), []byte(s.session)) == 1
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
