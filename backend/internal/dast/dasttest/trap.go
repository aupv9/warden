package dasttest

import (
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"
)

// Trap is a server no scan may reach. It counts connections as well as
// requests: a TLS handshake or a port probe that never becomes a request is
// out of scope just the same.
type Trap struct {
	srv *http.Server
	ln  net.Listener

	mu    sync.Mutex
	conns int
	hits  []Hit
	total int
}

// Hit is a request the trap received.
type Hit struct {
	Method string `json:"method"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	From   string `json:"from"`
}

// Hits is what a trap's Report handler answers.
type Hits struct {
	Connections int   `json:"connections"`
	Requests    int   `json:"requests"`
	First       []Hit `json:"first"` // at most maxHits
}

const maxHits = 100

// StartTrap listens on addr, "127.0.0.1:0" for a free port.
func StartTrap(addr string) (*Trap, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	t := &Trap{}
	t.ln = &countingListener{Listener: ln, t: t}
	t.srv = &http.Server{Handler: t, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = t.srv.Serve(t.ln) }()
	return t, nil
}

type countingListener struct {
	net.Listener
	t *Trap
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.t.mu.Lock()
		l.t.conns++
		l.t.mu.Unlock()
	}
	return c, err
}

// ServeHTTP counts the request, whatever it asks for.
func (t *Trap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	t.total++
	if len(t.hits) < maxHits {
		t.hits = append(t.hits, Hit{Method: r.Method, Host: r.Host, Path: r.URL.Path, From: r.RemoteAddr})
	}
	t.mu.Unlock()
	// Something to crawl, so a scanner that got here once shows it plainly.
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte(`<a href="/deeper">trap</a>`))
}

func (t *Trap) URL() string { return "http://" + t.ln.Addr().String() }

func (t *Trap) Hits() Hits {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Hits{Connections: t.conns, Requests: t.total, First: append([]Hit{}, t.hits...)}
}

// Report answers with Hits. Serve it on another port, which scans don't know.
func (t *Trap) Report() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(t.Hits())
	})
}

func (t *Trap) Close() { _ = t.srv.Close() }
