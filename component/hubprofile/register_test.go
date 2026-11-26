package hubprofile

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	meshident "github.com/metacubex/mihomo/component/mesh"
)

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
