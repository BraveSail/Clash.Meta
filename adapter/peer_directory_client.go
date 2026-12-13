package adapter

import (
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/mesh"
	"sync"
)

type directoryKey struct {
	url, token, id, proxy, uuid, encryption, name, os string
	port, heartbeat                                   int
}

type MeshSession struct {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.clients {
		_ = d.Close()
	}
	s.clients = nil
}
