// berid-server is a relay for berid: it keeps encrypted messages until their
// recipient collects them. It cannot read them. See protocol/PROTOCOL.md.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var version = "0.0.3"

// asset is the name of the release file, set by the release workflow.
var asset = ""

const (
	protocol      = 1
	maxWait       = 25
	maxBody       = 256 << 10
	maxMessage    = 160 << 10
	maxPackage    = 4 << 10
	maxKeys       = 100
	maxMailbox    = 1000
	maxBatch      = 100
	maxRecipients = 64
	maxBatchBytes = 4 << 20
	clockSkew     = 300
	messageAge    = 30 * 24 * time.Hour
	defaultRate   = 240
)

var (
	b64       = base64.RawURLEncoding.Strict()
	b32       = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	reAddress = regexp.MustCompile(`^[a-z2-7]{32}$`)
	reID      = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

func formatSeq(n int64) string { return fmt.Sprintf("%019d", n) }

func parseSeq(name string) int64 {
	s, _, _ := strings.Cut(name, ".")
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func addressOf(key []byte) string {
	h := sha256.Sum256(append([]byte("berid-address-v1"), key...))
	return b32.EncodeToString(h[:20])
}

// window counts or remembers things for a while and then forgets them.
type window struct {
	mu    sync.Mutex
	since time.Time
	span  time.Duration
	now   map[string]int
	old   map[string]int
}

func newWindow(span time.Duration) *window {
	return &window{span: span, since: time.Now(), now: map[string]int{}, old: map[string]int{}}
}

func (w *window) turn() {
	if time.Since(w.since) < w.span {
		return
	}
	if time.Since(w.since) < 2*w.span {
		w.old = w.now
	} else {
		w.old = map[string]int{}
	}
	w.now, w.since = map[string]int{}, time.Now()
}

// count adds one and returns the total of the current span.
func (w *window) count(k string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.turn()
	w.now[k]++
	return w.now[k]
}

// first reports whether k was not seen for at least one span.
func (w *window) first(k string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.turn()
	if w.now[k] > 0 || w.old[k] > 0 {
		return false
	}
	w.now[k] = 1
	return true
}

type server struct {
	store      *Store
	nonces     *window
	requests   *window
	claims     *window
	rate       int
	trustProxy bool
	stopping   chan struct{}
	source     string // SHA-256 of the running program
}

type failure struct {
	status  int
	message string
}

func (f failure) Error() string { return f.message }

func fail(status int, message string) error { return failure{status, message} }

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) clientIP(r *http.Request) string {
	if s.trustProxy {
		hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if ip := strings.TrimSpace(hops[len(hops)-1]); ip != "" {
			return ip
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

// authenticate checks the signature and returns the caller's address and the body.
func (s *server) authenticate(w http.ResponseWriter, r *http.Request) (string, []byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return "", nil, fail(413, "the request is too large")
	}
	key, err1 := b64.DecodeString(r.Header.Get("X-Berid-Key"))
	sig, err2 := b64.DecodeString(r.Header.Get("X-Berid-Signature"))
	stamp := r.Header.Get("X-Berid-Time")
	at, err3 := strconv.ParseInt(stamp, 10, 64)
	nonce := r.Header.Get("X-Berid-Nonce")
	if err1 != nil || err2 != nil || err3 != nil || len(key) != ed25519.PublicKeySize || !reID.MatchString(nonce) {
		return "", nil, fail(401, "the request is not signed correctly")
	}
	hash := sha256.Sum256(body)
	text := strings.Join([]string{
		"berid-request-v1", strings.ToLower(r.Host), r.URL.Path, stamp, nonce, hex.EncodeToString(hash[:]),
	}, "\n")
	if !ed25519.Verify(key, []byte(text), sig) {
		return "", nil, fail(401, "the signature does not match")
	}
	if d := time.Now().Unix() - at; d > clockSkew || d < -clockSkew {
		return "", nil, fail(401, "the clock of this device is wrong by more than 5 minutes")
	}
	address := addressOf(key)
	if !s.nonces.first(address + nonce) {
		return "", nil, fail(401, "this request was already used")
	}
	return address, body, nil
}

func isB64(v string, limit int) bool {
	if v == "" || len(v) > limit {
		return false
	}
	_, err := b64.DecodeString(v)
	return err == nil
}

type handler func(r *http.Request, me string, body []byte) (any, error)

func (s *server) signed(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.requests.count(s.clientIP(r)) > s.rate {
			reply(w, 429, map[string]string{"message": "too many requests, try again in a minute"})
			return
		}
		me, body, err := s.authenticate(w, r)
		var out any = struct{}{}
		if err == nil {
			out, err = h(r, me, body)
		}
		var f failure
		switch {
		case err == nil:
			reply(w, 200, out)
		case errors.As(err, &f):
			reply(w, f.status, map[string]string{"message": f.message})
		case errors.Is(err, errUnknown):
			reply(w, 404, map[string]string{"message": "this address is not registered here"})
		case errors.Is(err, errFull):
			reply(w, 507, map[string]string{"message": "the mailbox of this address is full"})
		default:
			log.Printf("%s: %v", r.URL.Path, err)
			reply(w, 500, map[string]string{"message": "internal error"})
		}
	}
}

func parse(body []byte, v any) error {
	if json.Unmarshal(body, v) != nil {
		return fail(400, "the request is not valid JSON")
	}
	return nil
}

func (s *server) keys(_ *http.Request, me string, body []byte) (any, error) {
	var q keyFile
	if err := parse(body, &q); err != nil {
		return nil, err
	}
	ok := len(q.Packages) <= maxKeys && (q.LastResort == "" || isB64(q.LastResort, maxPackage))
	for _, p := range q.Packages {
		ok = ok && isB64(p, maxPackage)
	}
	if !ok {
		return nil, fail(400, "the key packages are not valid")
	}
	return struct{}{}, s.store.AddKeys(me, q.Packages, q.LastResort)
}

func (s *server) claim(r *http.Request, _ string, body []byte) (any, error) {
	var q struct {
		Address string `json:"address"`
	}
	if err := parse(body, &q); err != nil {
		return nil, err
	}
	if !reAddress.MatchString(q.Address) {
		return nil, fail(400, "the address is not valid")
	}
	if s.claims.count(s.clientIP(r)) > max(1, s.rate/8) {
		return nil, fail(429, "too many new chats, try again in a minute")
	}
	p, err := s.store.Claim(q.Address)
	return map[string]string{"package": p}, err
}

// recipients is one address or a list of them.
type recipients []string

func (r *recipients) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*r = recipients{one}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(r))
}

func (s *server) send(_ *http.Request, _ string, body []byte) (any, error) {
	var q struct {
		To   recipients `json:"to"`
		ID   string     `json:"id"`
		Body string     `json:"body"`
	}
	if err := parse(body, &q); err != nil {
		return nil, err
	}
	ok := len(q.To) >= 1 && len(q.To) <= maxRecipients && reID.MatchString(q.ID) && isB64(q.Body, maxMessage)
	for _, to := range q.To {
		ok = ok && reAddress.MatchString(to)
	}
	if !ok {
		return nil, fail(400, "the message is not valid")
	}
	failed := []string{}
	for _, to := range q.To {
		err := s.store.Put(to, message{q.ID, q.Body})
		if len(q.To) == 1 && err != nil {
			return nil, err
		}
		if errors.Is(err, errUnknown) || errors.Is(err, errFull) {
			failed = append(failed, to)
		} else if err != nil {
			return nil, err
		}
	}
	return map[string]any{"failed": failed}, nil
}

func (s *server) poll(r *http.Request, me string, body []byte) (any, error) {
	var q struct {
		Wait int `json:"wait"`
	}
	if err := parse(body, &q); err != nil {
		return nil, err
	}
	timeout := time.NewTimer(time.Duration(min(max(q.Wait, 0), maxWait)) * time.Second)
	defer timeout.Stop()
	for {
		messages, left, wake, err := s.store.Poll(me)
		out := map[string]any{"messages": messages, "keys_left": left}
		if err != nil || len(messages) > 0 || q.Wait <= 0 {
			return out, err
		}
		select {
		case <-wake:
		case <-timeout.C:
			return out, nil
		case <-s.stopping:
			return out, nil
		case <-r.Context().Done():
			return out, nil
		}
	}
}

func (s *server) ack(_ *http.Request, me string, body []byte) (any, error) {
	var q struct {
		IDs []string `json:"ids"`
	}
	if err := parse(body, &q); err != nil {
		return nil, err
	}
	return struct{}{}, s.store.Ack(me, q.IDs)
}

func (s *server) handler(prefix string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"/v1/info", func(w http.ResponseWriter, _ *http.Request) {
		out := map[string]any{
			"name": "berid-server", "version": version, "protocol": protocol, "max_wait": maxWait,
		}
		if asset != "" && s.source != "" {
			out["asset"], out["source"] = asset, s.source
		}
		reply(w, 200, out)
	})
	for name, h := range map[string]handler{
		"keys": s.keys, "claim": s.claim, "send": s.send, "poll": s.poll, "ack": s.ack,
	} {
		mux.HandleFunc("POST "+prefix+"/v1/"+name, s.signed(h))
	}
	return mux
}

// ownHash lets clients compare this program with the published one. It is a claim,
// not a proof, and clients present it as such.
func ownHash() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func newServer(store *Store, rate int, trustProxy bool) *server {
	return &server{
		store:      store,
		nonces:     newWindow(2 * clockSkew * time.Second),
		requests:   newWindow(time.Minute),
		claims:     newWindow(time.Minute),
		rate:       rate,
		trustProxy: trustProxy,
		stopping:   make(chan struct{}),
		source:     ownHash(),
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8787", "address to listen on")
	dataDir := flag.String("data", "berid-data", "folder for the mailboxes")
	prefix := flag.String("prefix", "", "path in front of /v1, for example /relay")
	trustProxy := flag.Bool("trust-proxy", false, "take the client IP from X-Forwarded-For (only behind your own proxy)")
	rate := flag.Int("rate", defaultRate, "requests per minute for one IP address; an eighth of it may start new chats")
	show := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *show {
		fmt.Println("berid-server", version)
		return
	}
	store, err := openStore(*dataDir)
	if err != nil {
		log.Fatal(err)
	}
	s := newServer(store, *rate, *trustProxy)
	srv := &http.Server{
		Addr:              *listen,
		Handler:           s.handler(strings.TrimRight(*prefix, "/")),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      (maxWait + 30) * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() {
		for {
			store.Expire(messageAge)
			time.Sleep(time.Hour)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(s.stopping)
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
		close(done)
	}()
	log.Printf("berid-server %s on http://%s%s, data in %s", version, *listen, *prefix, *dataDir)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}
