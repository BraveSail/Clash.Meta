package hubprofile

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStagedHubOfflineRestoreAndAtomicETag(t *testing.T) {
	file := filepath.Join(t.TempDir(), "last.yaml")
	var online, broken atomic.Bool
	var requested atomic.Value
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/profile" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		requested.Store(r.Header.Get("If-None-Match"))
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		name := "live"
		rev := "1"
		if broken.Load() {
			name = "new"
			rev = "2"
		}
		w.Header().Set("ETag", name)
		w.Header().Set("X-Mesh-Revision", rev)
		_, _ = w.Write([]byte("profile: " + name))
	}))
	defer hub.Close()
	cfg := Config{URL: hub.URL, ID: "test", Token: "fixture", File: file}
	active := ""
	reject := false
	apply := func(data []byte, persist func() error) error {
		if reject {
			if b, _ := os.ReadFile(file); string(b) != "profile: live" {
				t.Error("published invalid candidate")
			}
			return errors.New("invalid profile")
		}
		if persist != nil {
			if err := persist(); err != nil {
				return err
			}
		}
		active = string(data)
		return nil
	}
	c, err := NewStaged(cfg, apply)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err = c.Pull(ctx); err == nil || active != "" {
		t.Fatal("offline first boot", err)
	}
	online.Store(true)
	if err = c.Pull(ctx); err != nil || active != "profile: live" {
		t.Fatal(err)
	}
	broken.Store(true)
	reject = true
	if err = c.Pull(ctx); err == nil || c.etag != "live" || c.revision != 1 {
		t.Fatal("committed rejected ETag", err)
	}
	reject = false
	if err = os.Mkdir(file+".pending", 0700); err != nil {
		t.Fatal(err)
	}
	if err = c.Pull(ctx); err == nil || active != "profile: live" || c.etag != "live" {
		t.Fatal("storage failure escaped", err)
	}
	if err = os.Remove(file + ".pending"); err != nil {
		t.Fatal(err)
	}
	if err = c.Pull(ctx); err != nil || requested.Load() != "live" || active != "profile: new" || c.etag != "new" {
		t.Fatal("did not retry", err)
	}
	saved, _ := os.ReadFile(file)
	info, _ := os.ReadFile(file + ".version")
	journal, _ := json.Marshal(savedProfile{saved, info})
	if err = atomicSave(file+".pending", journal); err != nil {
		t.Fatal(err)
	}
	if err = atomicSave(file, []byte("torn update")); err != nil {
		t.Fatal(err)
	}
	online.Store(false)
	active = ""
	next, err := NewStaged(cfg, apply)
	if err != nil {
		t.Fatal(err)
	}
	if err = next.restore(); err != nil || active != "profile: new" || next.revision != 2 || next.etag != "new" {
		t.Fatal("disk recovery", err)
	}
	if err = next.Pull(ctx); err == nil || active != "profile: new" {
		t.Fatal("offline cleared snapshot", err)
	}
}

func TestColdStartDoesNotWaitForHubAndOldResponseCannotWin(t *testing.T) {
	started := make(chan struct{})
	wait := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/profile" {
			http.Error(w, "no watch", 404)
			return
		}
		once.Do(func() { close(started) })
		select {
		case <-wait:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("delayed"))
	}))
	defer server.Close()
	applied := make(chan string, 4)
	cfg := Config{URL: server.URL, ID: "me", Token: "fixture", File: filepath.Join(t.TempDir(), "config.yaml")}
	if err := atomicSave(cfg.File, []byte("disk")); err != nil {
		t.Fatal(err)
	}
	client, err := New(cfg, func(data []byte) error { applied <- string(data); return nil })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { client.Start(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("bootstrap blocked")
	}
	if <-applied != "disk" {
		t.Fatal("not disk first")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no async pull")
	}
	if err = client.commitProfile([]byte("fresh"), "etag", 9, "watch"); err != nil {
		t.Fatal(err)
	}
	close(wait)
	if <-applied != "fresh" {
		t.Fatal("stale state")
	}
	select {
	case x := <-applied:
		t.Fatal("overwritten by ", x)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	if err = client.commitProfile([]byte("late"), "etag2", 10, "watch"); !errors.Is(err, context.Canceled) {
		t.Fatal("retired callback", err)
	}
}
