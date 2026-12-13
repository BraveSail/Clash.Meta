package hubprofile

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	meshident "github.com/metacubex/mihomo/component/mesh"
)

func TestManagedProfileNeverWritesTheHubResponse(t *testing.T) {
	path := t.TempDir() + "/profile.yaml"
	const body = "mesh: {directory-id: local}\n"
	var received string
	client := Client{
		config: Config{File: path, MemoryOnly: true},
		apply: func(b []byte) error {
			received = string(b)
			return nil
		},
	}
	if err := client.install([]byte(body), "a", 1, true); err != nil || received != body {
		t.Fatalf("in-memory apply failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("raw profile written in managed mode: %v", err)
	}
	client.config.MemoryOnly = false
	if err := client.install([]byte(body), "a", 1, true); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != body {
		t.Fatalf("standalone client lost its file: %v", err)
	}
}

func TestSignedBootstrapRegistersWithoutSharedToken(t *testing.T) {
	seed := make([]byte, 32)
	id := meshident.DeriveOn(seed)
	var approved, enrolled atomic.Bool
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.URL.Query().Has("token") {
			t.Error("shared credential must not cross the wire")
		}
		switch r.URL.Path {
		case "/register":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body["id"] != id || body["publicKey"] != meshident.PublicKeyBase64(seed) {
				t.Error("registration did not carry the expected public identity")
			}
			enrolled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/profile":
			if r.Header.Get(meshident.IDHeader) != id || r.Header.Get(meshident.SignatureHeader) == "" {
				t.Error("profile pull lacks a device signature")
			}
			if !approved.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("mode: rule\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hub.Close()

	var applied atomic.Bool
	client := &Client{
		config: Config{URL: hub.URL, ID: id, SigningSeed: seed, File: t.TempDir() + "/profile.yaml"},
		direct: hub.Client(),
		apply:  func(b []byte) error { applied.Store(len(b) != 0); return nil },
	}
	if err := client.Pull(context.Background()); err == nil || !enrolled.Load() || applied.Load() {
		t.Fatalf("unapproved pull: err=%v enrolled=%v applied=%v", err, enrolled.Load(), applied.Load())
	}
	approved.Store(true)
	if err := client.Pull(context.Background()); err != nil || !applied.Load() {
		t.Fatalf("approved pull: err=%v applied=%v", err, applied.Load())
	}
}
