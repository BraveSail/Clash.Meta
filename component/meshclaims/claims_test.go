package meshclaims

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestLeaseDoesNotFollowIdentity(t *testing.T) {
	v := &View{Names: map[string]string{"a.test": "a"}, Members: map[string]Member{"a": {UUID: "same"}}, Until: time.Now().Add(75 * time.Millisecond)}
	Publish(v)
	defer Publish(nil)
	a, b := net.Pipe()
	defer b.Close()
	release, e := Track(v, "a", 22, a)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, e = b.Read(make([]byte, 1)); e == nil {
		t.Fatal("session survived expiry")
	}
	if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("expired session left open")
	}
	if state, _, err := Current().Lookup("A.test."); state != Guarded || !errors.Is(err, ErrExpired) {
		t.Fatal(state, err)
	}
}
func TestKeyRevocationAndStaleGeneration(t *testing.T) {
	v := &View{Scope: "profile", Names: map[string]string{"a.test": "a"}, Members: map[string]Member{"a": {UUID: "same", Encryption: "old"}}, Until: time.Now().Add(time.Hour)}
	Publish(v)
	defer Publish(nil)
	a, b := net.Pipe()
	defer b.Close()
	release, e := Track(v, "a", 3389, a)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	next := *v
	next.Members = map[string]Member{"a": {UUID: "same", Encryption: "new"}}
	Publish(&next)
	Withdraw(v)
	if Current() != &next {
		t.Fatal("stale callback withdrew newer generation")
	}
	if _, e = Track(v, "a", 3389, b); !errors.Is(e, ErrWithdrawn) {
		t.Fatal("old generation allowed", e)
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = b.Read(make([]byte, 1)); e == nil {
		t.Fatal("key revoked flow still open")
	}
	if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("stale key session left open")
	}
}

func TestLiveProxyPortCannotReceiveMeshInbound(t *testing.T) {
	v := &View{Members: map[string]Member{"a": {UUID: "a"}}, Until: time.Now().Add(time.Hour)}
	Publish(v)
	defer Publish(nil)
	defer ReservePort("mixed", 0)
	a, b := net.Pipe()
	defer b.Close()
	release, e := Track(v, "a", 7777, a)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	ReserveAddress("mixed", "127.0.0.1:7777")
	if !v.Blocks(7777) {
		t.Fatal("live proxy allowed")
	}
	if _, e = Track(v, "a", 7777, b); !errors.Is(e, ErrRecursive) {
		t.Fatal(e)
	}
	if e = b.SetWriteDeadline(time.Now().Add(time.Second)); e == nil {
		if _, e = b.Write([]byte{1}); e == nil {
			t.Fatal("old flow still open")
		}
		if n, ok := e.(net.Error); ok && n.Timeout() {
			t.Fatal("waiting for old flow")
		}
	}
	ReservePort("mixed", 8888)
	if v.Blocks(7777) || !v.Blocks(8888) {
		t.Fatal("stale live ports")
	}
}
