package main

// These tests describe the protocol. By default they run against this server; with
// BERID_TEST_RELAY=http://... they run against any other relay, such as the PHP one.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

type user struct {
	t    *testing.T
	base string
	key  ed25519.PrivateKey
}

func relayURL(t *testing.T) string {
	if u := os.Getenv("BERID_TEST_RELAY"); u != "" {
		return strings.TrimRight(u, "/")
	}
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(store, 100000, false).handler(""))
	t.Cleanup(srv.Close)
	return srv.URL
}

func newUser(t *testing.T, base string) *user {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &user{t, base, key}
}

func (u *user) public() []byte  { return u.key.Public().(ed25519.PublicKey) }
func (u *user) address() string { return addressOf(u.public()) }

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

func (u *user) request(endpoint string, body any, at time.Time) *http.Request {
	raw, _ := json.Marshal(body)
	r, err := http.NewRequest("POST", u.base+"/v1/"+endpoint, bytes.NewReader(raw))
	if err != nil {
		u.t.Fatal(err)
	}
	loc, _ := url.Parse(r.URL.String())
	hash, nonce, stamp := sha256.Sum256(raw), newID(), fmt.Sprint(at.Unix())
	text := strings.Join([]string{"berid-request-v1", loc.Host, loc.Path, stamp, nonce, hex.EncodeToString(hash[:])}, "\n")
	r.Header.Set("X-Berid-Key", b64.EncodeToString(u.public()))
	r.Header.Set("X-Berid-Time", stamp)
	r.Header.Set("X-Berid-Nonce", nonce)
	r.Header.Set("X-Berid-Signature", b64.EncodeToString(ed25519.Sign(u.key, []byte(text))))
	return r
}

func (u *user) do(r *http.Request, want int) map[string]any {
	u.t.Helper()
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		u.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		u.t.Fatalf("%s: got %d, want %d: %s", r.URL.Path, res.StatusCode, want, raw)
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		u.t.Fatalf("%s: %v: %s", r.URL.Path, err, raw)
	}
	return out
}

func (u *user) call(endpoint string, body any, want int) map[string]any {
	u.t.Helper()
	return u.do(u.request(endpoint, body, time.Now()), want)
}

type obj = map[string]any

func TestAddress(t *testing.T) {
	want, err := os.ReadFile("../crates/berid-core/testdata/address_07.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := addressOf(bytes.Repeat([]byte{7}, 32)); got != strings.TrimSpace(string(want)) {
		t.Fatal(got)
	}
}

func TestInfo(t *testing.T) {
	res, err := http.Get(relayURL(t) + "/v1/info")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var info struct{ Protocol int }
	if json.NewDecoder(res.Body).Decode(&info) != nil || info.Protocol != 1 {
		t.Fatal("bad info")
	}
}

func TestKeysAreHandedOutOnceThenLastResort(t *testing.T) {
	base := relayURL(t)
	a, b := newUser(t, base), newUser(t, base)
	a.call("claim", obj{"address": b.address()}, 404)
	b.call("keys", obj{"packages": []string{"b25l", "dHdv"}, "last_resort": "bGFzdA"}, 200)
	for _, want := range []string{"b25l", "dHdv", "bGFzdA", "bGFzdA"} {
		if got := a.call("claim", obj{"address": b.address()}, 200)["package"]; got != want {
			t.Fatalf("got %v, want %s", got, want)
		}
	}
	b.call("keys", obj{"packages": []string{"bmV3"}}, 200)
	if n := b.call("poll", obj{"wait": 0}, 200)["keys_left"]; n != float64(1) {
		t.Fatal(n)
	}
	a.call("claim", obj{"address": b.address()}, 200)
	if got := a.call("claim", obj{"address": b.address()}, 200)["package"]; got != "bGFzdA" {
		t.Fatal("the last-resort package was lost:", got)
	}
	b.call("keys", obj{"packages": []string{"not base64!"}}, 400)
}

func TestMailbox(t *testing.T) {
	base := relayURL(t)
	a, b, c := newUser(t, base), newUser(t, base), newUser(t, base)
	ids := []string{newID(), newID(), newID()}
	a.call("send", obj{"to": b.address(), "id": ids[0], "body": "bTA"}, 404)
	b.call("keys", obj{"last_resort": "bGFzdA"}, 200)
	for i, id := range ids {
		body := b64.EncodeToString([]byte{byte(i)})
		a.call("send", obj{"to": b.address(), "id": id, "body": body}, 200)
		a.call("send", obj{"to": b.address(), "id": id, "body": body}, 200) // sent twice, kept once
	}
	list := func(u *user) (out []string) {
		for _, m := range u.call("poll", obj{"wait": 0}, 200)["messages"].([]any) {
			out = append(out, m.(obj)["id"].(string))
		}
		return
	}
	if got := list(b); fmt.Sprint(got) != fmt.Sprint(ids) {
		t.Fatal(got, ids)
	}
	c.call("ack", obj{"ids": ids}, 200) // somebody else's mailbox stays untouched
	if len(list(c)) != 0 || len(list(b)) != 3 {
		t.Fatal("mailboxes are mixed up")
	}
	b.call("ack", obj{"ids": ids[:2]}, 200)
	if got := list(b); len(got) != 1 || got[0] != ids[2] {
		t.Fatal(got)
	}
	a.call("send", obj{"to": "../../etc", "id": newID(), "body": "bTA"}, 400)
	a.call("send", obj{"to": b.address(), "id": "../../../../../../../../", "body": "bTA"}, 400)
	a.call("send", obj{"to": b.address(), "id": newID(), "body": strings.Repeat("A", 170000)}, 400)
	a.call("send", obj{"to": b.address(), "id": newID(), "body": strings.Repeat("A", 300000)}, 413)
}

func TestOneMessageForMany(t *testing.T) {
	base := relayURL(t)
	a, b, c, gone := newUser(t, base), newUser(t, base), newUser(t, base), newUser(t, base)
	b.call("keys", obj{"last_resort": "bGFzdA"}, 200)
	c.call("keys", obj{"last_resort": "bGFzdA"}, 200)
	id := newID()
	out := a.call("send", obj{"to": []string{b.address(), gone.address(), c.address()}, "id": id, "body": "bTA"}, 200)
	if f := out["failed"].([]any); len(f) != 1 || f[0] != gone.address() {
		t.Fatal(out)
	}
	for _, u := range []*user{b, c} {
		m := u.call("poll", obj{"wait": 0}, 200)["messages"].([]any)
		if len(m) != 1 || m[0].(obj)["id"] != id {
			t.Fatal(m)
		}
	}
	a.call("send", obj{"to": []string{}, "id": newID(), "body": "bTA"}, 400)
	a.call("send", obj{"to": []string{b.address(), "x"}, "id": newID(), "body": "bTA"}, 400)
}

func TestForgedRequests(t *testing.T) {
	base := relayURL(t)
	a, b := newUser(t, base), newUser(t, base)

	r := a.request("poll", obj{"wait": 0}, time.Now())
	replay := r.Clone(r.Context())
	replay.Body, _ = r.GetBody()
	a.do(r, 200)
	a.do(replay, 401)

	a.do(a.request("poll", obj{"wait": 0}, time.Now().Add(-10*time.Minute)), 401)
	a.do(a.request("poll", obj{"wait": 0}, time.Now().Add(10*time.Minute)), 401)

	r = a.request("poll", obj{"wait": 0}, time.Now())
	r.Header.Set("X-Berid-Key", b64.EncodeToString(b.public()))
	a.do(r, 401)

	r = a.request("ack", obj{"ids": []string{}}, time.Now())
	r.Body = io.NopCloser(strings.NewReader(`{"ids":["x"]}`))
	r.ContentLength = 13
	a.do(r, 401)

	r = a.request("poll", obj{"wait": 0}, time.Now()) // signed for one endpoint, used on another
	r.URL.Path = strings.Replace(r.URL.Path, "/poll", "/ack", 1)
	a.do(r, 401)

	r = a.request("poll", obj{"wait": 0}, time.Now())
	r.Header.Del("X-Berid-Signature")
	a.do(r, 401)
}

func TestPollWaitsForAMessage(t *testing.T) {
	if os.Getenv("BERID_TEST_RELAY") != "" {
		t.Skip("waiting is optional for a relay")
	}
	base := relayURL(t)
	a, b := newUser(t, base), newUser(t, base)
	b.call("keys", obj{"last_resort": "bGFzdA"}, 200)
	go func() {
		time.Sleep(200 * time.Millisecond)
		a.call("send", obj{"to": b.address(), "id": newID(), "body": "bTA"}, 200)
	}()
	start := time.Now()
	n := len(b.call("poll", obj{"wait": 10}, 200)["messages"].([]any))
	if took := time.Since(start); n != 1 || took > 5*time.Second {
		t.Fatal(n, took)
	}
}

func TestLimitsAndExpiry(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.Repeat("a", 32)
	if err := store.AddKeys(addr, nil, "bGFzdA"); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(addr, message{newID(), "bTA"}); err != nil {
		t.Fatal(err)
	}
	store.Expire(time.Hour)
	if len(store.files(addr)) != 1 {
		t.Fatal("expired too early")
	}
	time.Sleep(5 * time.Millisecond)
	store.Expire(time.Millisecond)
	if len(store.files(addr)) != 0 {
		t.Fatal("did not expire")
	}
	w := newWindow(20 * time.Millisecond)
	if !w.first("x") || w.first("x") {
		t.Fatal("replay window")
	}
	time.Sleep(50 * time.Millisecond)
	if !w.first("x") {
		t.Fatal("window does not forget")
	}
}
