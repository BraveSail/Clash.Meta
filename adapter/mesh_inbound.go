package adapter

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/meshclaims"
	"github.com/metacubex/mihomo/transport/vless"
	"github.com/metacubex/mihomo/transport/vless/encryption"

	"github.com/metacubex/sing-vmess"
)

type meshInbound struct {
	view     atomic.Pointer[meshclaims.View]
	listener net.Listener
	crypto   *encryption.ServerInstance
	pending  sync.Map
	done     chan struct{}
}

func listenMesh(address, private string) (*meshInbound, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server, err := encryption.NewServer(private)
	if err != nil || server == nil {
		l.Close()
		if err == nil {
			err = meshclaims.ErrPending
		}
		return nil, err
	}
	in := &meshInbound{listener: l, crypto: server, done: make(chan struct{})}
	go in.accept()
	return in, nil
}

func (in *meshInbound) accept() {
	defer close(in.done)
	slots := make(chan struct{}, 128)
	for {
		raw, err := in.listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			in.pending.Store(raw, true)
			go func() {
				defer func() { in.pending.Delete(raw); <-slots; raw.Close() }()
				in.serve(raw)
			}()
		default:
			raw.Close()
		}
	}
}

func (in *meshInbound) close() {
	in.view.Store(nil)
	in.listener.Close()
	<-in.done
	in.pending.Range(func(k, v any) bool { k.(net.Conn).Close(); return true })
	_ = in.crypto.Close()
}

func (in *meshInbound) serve(raw net.Conn) {
	v := in.view.Load()
	if v == nil || v != meshclaims.Current() {
		return
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	c, err := in.crypto.Handshake(raw, nil)
	if err != nil {
		return
	}
	var h [19]byte
	if _, err = io.ReadFull(c, h[:]); err != nil || h[0] != vless.Version || h[17] != 0 {
		return
	}
	var credential [16]byte
	copy(credential[:], h[1:17])
	if v != meshclaims.Current() || v != in.view.Load() {
		return
	}
	id := v.Users[credential]
	if v.Check(id) != nil {
		return
	}
	network := "tcp"
	switch h[18] {
	case vless.CommandTCP:
	case vless.CommandUDP:
		network = "udp"
	default:
		return
	}
	dest, err := vmess.AddressSerializer.ReadAddrPort(c)
	if err != nil || dest.IsFqdn() || !dest.Addr.IsLoopback() || dest.Port == 0 {
		return
	}
	release, err := meshclaims.Track(v, id, dest.Port, raw)
	if err != nil {
		return
	}
	defer release()
	in.pending.Delete(raw)
	local, err := net.DialTimeout(network, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(dest.Port))), 5*time.Second)
	if err != nil {
		return
	}
	defer local.Close()
	if _, err = c.Write([]byte{vless.Version, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	if network == "udp" {
		serveMeshUDP(c, local)
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(c, local); c.Close() }()
	_, _ = io.Copy(local, c)
	local.Close()
	<-done
}

func serveMeshUDP(c, local net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.Close()
		buf := make([]byte, 65537)
		for {
			_ = local.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, e := local.Read(buf[2:])
			if e != nil {
				return
			}
			binary.BigEndian.PutUint16(buf[:2], uint16(n))
			if _, e = c.Write(buf[:n+2]); e != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		if _, e := io.ReadFull(c, buf[:2]); e != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(buf[:2]))
		if _, e := io.ReadFull(c, buf[:n]); e != nil {
			break
		}
		if _, e := local.Write(buf[:n]); e != nil {
			break
		}
	}
	local.Close()
	<-done
}
