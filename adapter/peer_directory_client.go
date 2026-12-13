package adapter

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/mesh"
	"github.com/metacubex/mihomo/component/meshclaims"
	C "github.com/metacubex/mihomo/constant"
)

type directoryKey struct {
	url, token, id, proxy, uuid, encryption, name, os string
	port, heartbeat                                   int
}

type MeshSession struct {
	view    *meshclaims.View
	peer    *TailnetPeer
	private string
	port    int
	inbound *meshInbound

	mu       sync.Mutex
	clients  map[directoryKey]*outbound.PeerDirectory
	registry *mesh.StatusRegistry
}

func (s *MeshSession) directory(o outbound.PeerDirectoryOption) (*outbound.PeerDirectory, error) {
	key := directoryKey{o.URL, o.Token, o.ID, o.ViaProxy, o.UUID, o.Encryption, o.Hostname, o.OS, o.Port, o.Heartbeat}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.clients[key]; d != nil {
		return d, nil
	}
	d, err := outbound.PreparePeerDirectory(o)
	if err != nil {
		return nil, err
	}
	if s.clients == nil {
		s.clients = make(map[directoryKey]*outbound.PeerDirectory)
	}
	if s.registry == nil {
		s.registry = mesh.RegistryFor(o.ID, o.Port, o.URL)
	}
	d.SetRegistry(s.registry)
	s.clients[key] = d
	return d, nil
}

func (s *MeshSession) Activate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	mesh.Publish(s.registry)
	for _, d := range s.clients {
		d.Start()
	}
}

func (s *MeshSession) Close() {
	if s == nil {
		return
	}
	if s.inbound != nil {
		s.inbound.close()
		s.inbound = nil
	}
	if s.peer != nil {
		_ = s.peer.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.clients {
		_ = d.Close()
	}
	s.clients = nil
}

func GuardOnly(blocked map[uint16]bool) *MeshSession {
	return &MeshSession{view: &meshclaims.View{Names: map[string]string{}, Blocked: blocked}}
}

func PrepareMesh(v *meshclaims.View, private string, o outbound.PeerDirectoryOption) (*MeshSession, error) {
	s := &MeshSession{view: v, private: private, port: o.Port}
	d, err := s.directory(o)
	if err != nil {
		return nil, err
	}
	peer := &TailnetPeer{Base: outbound.NewBase(outbound.BaseOption{Name: "mesh", Type: C.TailnetPeer, UDP: true}),
		directory: d, registry: s.registry, view: v}
	s.peer = peer
	v.Route = NewProxy(peer)
	v.Control = NewProxy(&hubControl{Base: outbound.NewBase(outbound.BaseOption{Name: "mesh-control", Type: C.Direct}), view: v})
	return s, nil
}

func (s *MeshSession) HasName(name string) bool {
	if s == nil || s.view == nil {
		return false
	}
	return s.view.Names[meshclaims.Name(name)] != ""
}

func (s *MeshSession) remember(persist func() error) error {
	save := func() error {
		if persist == nil {
			return nil
		}
		return persist()
	}
	file := filepath.Join(C.Path.HomeDir(), "mesh-names.json")
	names := map[string]bool{}
	data, err := os.ReadFile(file)
	if err == nil {
		if e := json.Unmarshal(data, &names); e != nil || names == nil {
			return errors.New("mesh: cannot restore protected names")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if s.view == nil {
		if len(names) == 0 && meshclaims.Current() == nil {
			return save()
		}
		s.view = &meshclaims.View{Names: map[string]string{}}
	}
	if names[s.view.ControlHost] && s.view.ControlHost != "" {
		return meshclaims.ErrRecursive
	}
	prior := len(names)
	if old := meshclaims.Current(); old != nil {
		for n := range old.Names {
			names[n] = true
		}
	}
	for name := range s.view.Names {
		names[name] = true
	}
	for name := range names {
		if _, ok := s.view.Names[name]; !ok {
			s.view.Names[name] = ""
		}
	}
	if prior == len(names) {
		return save()
	}
	if err = writeNames(file, names); err != nil {
		return err
	}
	if err = save(); err != nil {
		if data == nil {
			return errors.Join(err, os.Remove(file))
		}
		return errors.Join(err, writeNames(file, json.RawMessage(data)))
	}
	return nil
}

func writeNames(file string, names any) error {
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".mesh-names-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = errors.Join(json.NewEncoder(f).Encode(names), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

func (s *MeshSession) Commit(previous *MeshSession, listen bool, persist func() error) error {
	if s == nil {
		return errors.New("mesh: nil candidate")
	}
	if previous == s {
		if err := s.Listen(listen); err != nil {
			return err
		}
		if persist != nil {
			return persist()
		}
		return nil
	}
	reuse := listen && s.peer != nil && previous != nil && previous.inbound != nil && previous.port == s.port && previous.private == s.private && previous.view.Bind == s.view.Bind && s.view.Check(s.view.Self) == nil
	if !reuse {
		if err := s.Listen(listen); err != nil {
			return err
		}
	}
	if err := s.remember(persist); err != nil {
		return err
	}
	if reuse {
		s.inbound, previous.inbound = previous.inbound, nil
	}
	if previous != nil && s.peer != nil {
		for key, d := range s.clients {
			if old := previous.clients[key]; old != nil {
				delete(previous.clients, key)
				_ = d.Close()
				s.clients[key] = old
				s.peer.directory = old
				s.peer.registry = previous.registry
				s.registry = previous.registry
			}
		}
	}
	meshclaims.Publish(s.view)
	if s.inbound != nil {
		s.inbound.view.Store(s.view)
	}
	s.Activate()
	previous.Close()
	return nil
}

func (s *MeshSession) Listen(enable bool) error {
	if s == nil || s.peer == nil {
		return nil
	}
	if !enable || s.view.Check(s.view.Self) != nil {
		if s.inbound != nil {
			s.inbound.close()
			s.inbound = nil
		}
		return nil
	}
	if s.inbound == nil {
		l, err := listenMesh(net.JoinHostPort(s.view.Bind, strconv.Itoa(s.port)), s.private)
		if err != nil {
			return err
		}
		s.inbound = l
	}
	if meshclaims.Current() == s.view {
		s.inbound.view.Store(s.view)
	}
	return nil
}

func (s *MeshSession) ReservedPorts() map[uint16]bool {
	ports := map[uint16]bool{}
	if s != nil && s.view != nil {
		for p, b := range s.view.Blocked {
			if p != uint16(s.port) {
				ports[p] = b
			}
		}
	}
	return ports
}
