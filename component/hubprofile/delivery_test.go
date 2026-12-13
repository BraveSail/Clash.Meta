package hubprofile

import (
	"bytes"
	"errors"
	"github.com/metacubex/mihomo/component/mesh"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestProfileCommitRetriesRejectsAndIgnoresStaleDelivery(t *testing.T) {
	p := filepath.Join(t.TempDir(), "profile.yaml")
	if err := os.WriteFile(p, []byte("mode: rule"), 0600); err != nil {
		t.Fatal(err)
	}
	reg := mesh.NewStatusRegistry(nil, "https://hub.test")
	mesh.Publish(reg)
	defer mesh.Publish(nil)
	calls := 0
	c := Client{config: Config{File: p, ID: "local", URL: "https://hub.test"}, apply: func(data []byte) error {
		calls++
		if calls == 1 {
			return errors.New("test invalid candidate")
		}
		return nil
	}}
	msg := []byte(`{"type":"profile","revision":8,"etag":"v8","yaml":"mode: global"}`)
	if err := c.handleMessage(msg); err == nil {
		t.Fatal("accepted rejected apply")
	}
	if b, _ := os.ReadFile(p); string(b) != "mode: rule" || c.etag != "" {
		t.Fatal("last good lost")
	}
	if err := c.handleMessage(msg); err != nil {
		t.Fatal(err)
	}
	if err := c.commitProfile([]byte("mode: rule"), "v7", 7, "pull"); err != nil {
		t.Fatal(err)
	}
	if err := c.handleMessage(bytes.ReplaceAll(bytes.ReplaceAll(msg, []byte("v8"), []byte("v9")), []byte(":8,"), []byte(":9,"))); err != nil {
		t.Fatal(err)
	}
	u, _ := c.watchURL()
	target, _ := url.Parse(u)
	if calls != 2 || reg.Status().Channel.Applies != 1 || target.Query().Get("etag") != "v9" {
		t.Fatalf("calls=%d status=%+v", calls, reg.Status().Channel)
	}
	if b, _ := os.ReadFile(p); string(b) != "mode: global" {
		t.Fatal("rollback from stale delivery")
	}
}
