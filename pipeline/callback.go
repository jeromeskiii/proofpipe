package pipeline

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CallbackHit is one inbound request observed by the pipeline's callback server.
type CallbackHit struct {
	Method string
	Path   string
	Query  string
	At     time.Time
}

// CallbackServer is a local HTTP listener used by callback-based proofs (SSRF).
type CallbackServer struct {
	ln   net.Listener
	srv  *http.Server
	mu   sync.Mutex
	hits []CallbackHit
}

// NewCallbackServer binds a local listener on 127.0.0.1:0.
func NewCallbackServer() (*CallbackServer, error) {
	return NewCallbackServerAt("127.0.0.1:0")
}

// NewCallbackServerAt binds a callback listener on addr (e.g. 0.0.0.0:8888
// when a tunnel forwards a public URL to this port).
func NewCallbackServerAt(addr string) (*CallbackServer, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	cs := &CallbackServer{ln: ln}
	cs.srv = &http.Server{Handler: http.HandlerFunc(cs.handle)}
	go func() { _ = cs.srv.Serve(ln) }()
	return cs, nil
}

func (cs *CallbackServer) handle(w http.ResponseWriter, r *http.Request) {
	cs.mu.Lock()
	cs.hits = append(cs.hits, CallbackHit{
		Method: r.Method,
		Path:   r.URL.Path,
		Query:  r.URL.RawQuery,
		At:     time.Now().UTC(),
	})
	cs.mu.Unlock()
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok")
}

// BaseURL is the http URL of the callback listener. Wildcard binds are
// reported as 127.0.0.1 so local targets can reach them.
func (cs *CallbackServer) BaseURL() string {
	addr := cs.ln.Addr().String()
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" {
			addr = net.JoinHostPort("127.0.0.1", port)
		}
	}
	return "http://" + addr
}

// Mark returns the current callback log position. Pass it to HitSince to
// only observe callbacks caused by a replay that starts after the mark.
func (cs *CallbackServer) Mark() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return len(cs.hits)
}

// Hit reports whether any observed callback path starts with prefix.
func (cs *CallbackServer) Hit(prefix string) bool {
	return cs.HitSince(0, prefix)
}

// HitSince reports whether a callback matching prefix arrived at or after mark.
func (cs *CallbackServer) HitSince(mark int, prefix string) bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if mark < 0 {
		mark = 0
	}
	for _, h := range cs.hits[mark:] {
		if h.Path == prefix || strings.HasPrefix(h.Path, prefix+"/") {
			return true
		}
	}
	return false
}

// NewCallbackToken returns a random token used to tag callback URLs and keep
// candidates and attempts isolated from each other.
func NewCallbackToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("t%d", time.Now().UnixNano())
}

// NewRunID returns a timestamped run identifier with a random suffix so two
// runs in the same second do not overwrite each other's directory.
func NewRunID() string {
	suffix := NewCallbackToken()
	if len(suffix) > 6 {
		suffix = suffix[:6]
	}
	return "run-" + time.Now().UTC().Format("20060102-150405") + "-" + suffix
}

// Close shuts the callback server down.
func (cs *CallbackServer) Close() {
	_ = cs.srv.Close()
}
