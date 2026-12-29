package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	errUnknown = errors.New("unknown address")
	errFull    = errors.New("mailbox is full")
)

// Store keeps every mailbox in its own folder:
//
//	<root>/<address>/keys.json      key packages waiting to be used
//	<root>/<address>/<seq>.<id>     one message, still encrypted
//
// Plain files are enough for a small relay and need no database.
type Store struct {
	root string
	mu   sync.Mutex
	seq  int64
	wake map[string]chan struct{}
}

type keyFile struct {
	Packages   []string `json:"packages"`
	LastResort string   `json:"last_resort,omitempty"`
}

type message struct {
	ID   string `json:"id"`
	Body string `json:"body"`
}

func openStore(root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return &Store{root: root, wake: map[string]chan struct{}{}}, nil
}

// writeFile replaces a file in one step, so a crash cannot leave half of it.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) keys(addr string) (k keyFile, err error) {
	raw, err := os.ReadFile(filepath.Join(s.root, addr, "keys.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return k, errUnknown
	}
	if err == nil {
		err = json.Unmarshal(raw, &k)
	}
	return k, err
}

func (s *Store) saveKeys(addr string, k keyFile) error {
	raw, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.root, addr, "keys.json"), raw)
}

func (s *Store) AddKeys(addr string, packages []string, lastResort string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keys(addr)
	if errors.Is(err, errUnknown) {
		err = os.MkdirAll(filepath.Join(s.root, addr), 0o700)
	}
	if err != nil {
		return err
	}
	k.Packages = append(k.Packages, packages...)
	if n := len(k.Packages) - maxKeys; n > 0 {
		k.Packages = k.Packages[n:]
	}
	if lastResort != "" {
		k.LastResort = lastResort
	}
	return s.saveKeys(addr, k)
}

// Claim hands out a key package once. When none is left it falls back to the
// last-resort one, which may be used more than once.
func (s *Store) Claim(addr string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keys(addr)
	if err != nil {
		return "", err
	}
	if len(k.Packages) == 0 {
		if k.LastResort == "" {
			return "", errUnknown
		}
		return k.LastResort, nil
	}
	p := k.Packages[0]
	k.Packages = k.Packages[1:]
	return p, s.saveKeys(addr, k)
}

func (s *Store) files(addr string) []string {
	entries, _ := os.ReadDir(filepath.Join(s.root, addr))
	var names []string
	for _, e := range entries {
		if seq, _, ok := strings.Cut(e.Name(), "."); ok && len(seq) == 19 && !strings.HasSuffix(e.Name(), ".tmp") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func (s *Store) Put(addr string, m message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.keys(addr); err != nil {
		return err
	}
	names := s.files(addr)
	for _, n := range names {
		if strings.HasSuffix(n, "."+m.ID) {
			return nil // the client sends again when it missed our answer
		}
	}
	if len(names) >= maxMailbox {
		return errFull
	}
	// Nanoseconds keep the order over restarts; the max keeps it if the clock steps back.
	s.seq = max(s.seq+1, time.Now().UnixNano())
	if len(names) > 0 {
		s.seq = max(s.seq, parseSeq(names[len(names)-1])+1)
	}
	if err := writeFile(filepath.Join(s.root, addr, formatSeq(s.seq)+"."+m.ID), []byte(m.Body)); err != nil {
		return err
	}
	if c, ok := s.wake[addr]; ok {
		close(c)
		delete(s.wake, addr)
	}
	return nil
}

// Poll returns waiting messages. When there are none, the channel is closed as
// soon as one arrives.
func (s *Store) Poll(addr string) (out []message, keysLeft int, wake <-chan struct{}, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keys(addr)
	if err != nil && !errors.Is(err, errUnknown) {
		return nil, 0, nil, err
	}
	out = []message{}
	size := 0
	for _, n := range s.files(addr) {
		raw, err := os.ReadFile(filepath.Join(s.root, addr, n))
		if err != nil {
			return nil, 0, nil, err
		}
		size += len(raw)
		if len(out) > 0 && (len(out) >= maxBatch || size > maxBatchBytes) {
			break
		}
		_, id, _ := strings.Cut(n, ".")
		out = append(out, message{ID: id, Body: string(raw)})
	}
	if len(out) == 0 && err == nil {
		c, ok := s.wake[addr]
		if !ok {
			c = make(chan struct{})
			s.wake[addr] = c
		}
		wake = c
	}
	return out, len(k.Packages), wake, nil
}

func (s *Store) Ack(addr string, ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := map[string]bool{}
	for _, id := range ids {
		gone[id] = true
	}
	for _, n := range s.files(addr) {
		if _, id, _ := strings.Cut(n, "."); gone[id] {
			if err := os.Remove(filepath.Join(s.root, addr, n)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Expire removes messages nobody collected in time.
func (s *Store) Expire(age time.Duration) {
	limit := time.Now().Add(-age).UnixNano()
	boxes, _ := os.ReadDir(s.root)
	for _, b := range boxes {
		s.mu.Lock()
		for _, n := range s.files(b.Name()) {
			if parseSeq(n) < limit {
				_ = os.Remove(filepath.Join(s.root, b.Name(), n))
			}
		}
		s.mu.Unlock()
	}
}
