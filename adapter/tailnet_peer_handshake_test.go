package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing_vless"
	M "github.com/metacubex/sing/common/metadata"
	SN "github.com/metacubex/sing/common/network"
)

const meshTestGreeting = "SSH-2.0-test\r\n"

type meshServerFirstHandler struct{}

func (meshServerFirstHandler) NewConnection(_ context.Context, conn net.Conn, meta M.Metadata) error {
	if meta.Destination.String() != "127.0.0.1:2222" {
		return fmt.Errorf("unexpected service destination: %s", meta.Destination)
	}
	_, err := io.WriteString(conn, meshTestGreeting)
	return err
}

func (meshServerFirstHandler) NewPacketConnection(context.Context, SN.PacketConn, M.Metadata) error {
	return errors.New("expected TCP, received UDP")
}

func (meshServerFirstHandler) NewError(context.Context, error) {}

func TestCountedMeshConnReceivesServerGreetingBeforeClientData(t *testing.T) {
	const testID = "counted-mesh-server-first-test"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	local, peer := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
	deadline, _ := ctx.Deadline()
	_ = local.SetDeadline(deadline)
	_ = peer.SetDeadline(deadline)

	server := sing_vless.NewService[int](meshServerFirstHandler{})
	server.UpdateUsers([]int{1}, []string{testID}, []string{""})
	serverResult := make(chan error, 1)
	go func() {
		defer peer.Close()
		serverResult <- server.NewConnection(ctx, peer, M.Metadata{})
	}()

	proxy, err := outbound.NewVless(outbound.VlessOption{
		Name: "test-mesh", Server: "127.0.0.1", Port: 23333, UUID: testID,
	})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := proxy.StreamConnContext(ctx, local, &C.Metadata{
		NetWork: C.TCP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 2222,
	})
	if err != nil {
		t.Fatal(err)
	}
	unwrapped := outbound.NewConn(remote, proxy)
	if !N.NeedHandshake(unwrapped) {
		t.Fatal("test requires an outbound whose VLESS request is still pending")
	}
	counted := &countedConn{Conn: unwrapped, release: func() {}}

	// The TCP tunnel primes an EarlyConn even when there is no client payload.
	// Read the greeting without sending the application's first byte.
	if N.NeedHandshake(counted) {
		if _, err := counted.Write(nil); err != nil {
			t.Fatalf("send the VLESS request without a payload: %v", err)
		}
	}
	got := make([]byte, len(meshTestGreeting))
	if _, err := io.ReadFull(counted, got); err != nil {
		t.Fatalf("wait for a server-first greeting over the counted Mesh connection: %v", err)
	}
	if string(got) != meshTestGreeting {
		t.Fatalf("unexpected server greeting: %q", got)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
	if N.NeedHandshake(counted) {
		t.Fatal("connection still needs its request header after the greeting")
	}
}
