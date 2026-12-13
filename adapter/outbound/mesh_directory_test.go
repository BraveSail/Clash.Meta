package outbound

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
)

func TestDirectoryActivationIdentityCacheAndNetworkChange(t *testing.T) {
	root := t.TempDir()
	old := C.Path.HomeDir()
	C.SetHomeDir(root)
	defer C.SetHomeDir(old)
	defer cachefile.Cache().Close()
	reports := make(chan bool, 6)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/report":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			reports <- r.Header.Get("X-Mesh-Signature") != "" && body["uuid"] != nil && body["encryption"] != nil
		case "/lookup":
			fmt.Fprint(w, `{"nodes":{"a":{"id":"a","addr":"192.0.2.1","port":23123,"uuid":"a-new","encryption":"remote-key"}}}`)
			return
		}
		fmt.Fprint(w, "{}")
	}))
	defer server.Close()
	makeDirectory := func() *PeerDirectory {
		d, err := PreparePeerDirectory(PeerDirectoryOption{ID: "self", Name: "test", URL: server.URL})
		if err != nil {
			t.Fatal(err)
		}
		d.SetRegistry(mesh.NewStatusRegistry(nil, server.URL))
		return d
	}
	await := func() {
		t.Helper()
		select {
		case signed := <-reports:
			if !signed {
				t.Fatal("incomplete first report")
			}
		case <-time.After(6 * time.Second):
			t.Fatal("missing report")
		}
	}
	d := makeDirectory()
	defer d.Close()
	if len(reports) != 0 {
		t.Fatal("published before activation")
	}
	d.Start()
	d.Start()
	await()
	d.InjectNetworkChange()
	d.InjectNetworkChange()
	await()
	ep, err := d.ResolveEndpoint(context.Background(), "a", "a-new")
	if err != nil || ep.Encryption != "remote-key" {
		t.Fatalf("lookup: %v", err)
	}
	d.storePersistedPeer("old", cachedPeer{addr: "192.0.2.2", port: 10, at: time.Now()})
	d.storePersistedPeer("b", cachedPeer{addr: "192.0.2.2", port: 20, at: time.Now(), uuid: "key-b", encryption: "b"})
	d2 := makeDirectory()
	defer d2.Close()
	d2.loadPersistedPeers()
	restored, err := d2.Endpoint(context.Background(), "a")
	if err != nil || restored.Source != "persisted" || restored.UUID != "a-new" || restored.Encryption != "remote-key" || restored.Port != 23123 {
		t.Fatalf("restored=%+v: %v", restored, err)
	}
	if _, ok := d2.peers["old"]; ok {
		t.Fatal("incomplete cache entry restored")
	}
	d2.ForgetEndpoint("a", restored)
	if len(d2.peers) != 1 || d2.peers["b"].uuid != "key-b" {
		t.Fatal("forgot unrelated entry")
	}
	if _, err := d2.ResolveEndpoint(context.Background(), "a", "a-old"); err == nil {
		t.Fatal("mismatched identity accepted")
	}
}

func TestLateIPv6LookupCannotReplaceNewLink(t *testing.T) {
	started, allow := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lookup" {
			close(started)
			<-allow
			fmt.Fprint(w, `{"nodes":{"a":{"id":"a","addr":"2001:db8::1","port":23454,"uuid":"old","encryption":"old"}}}`)
		}
	}))
	defer server.Close()
	d, err := PreparePeerDirectory(PeerDirectoryOption{URL: server.URL, Token: "fixture", ID: "local"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	done := make(chan error, 1)
	go func() { _, e := d.Endpoint(context.Background(), "a"); done <- e }()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(allow)
		t.Fatal("no lookup")
	}
	d.mu.Lock()
	d.lastInject = time.Now()
	d.mu.Unlock()
	d.InjectNetworkChange()
	d.InjectNetworkChange()
	close(allow)
	if <-done == nil {
		t.Fatal("late IPv6 answer committed")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.peers) != 0 || d.trailing == nil {
		t.Fatal("lost final network transition")
	}
}
