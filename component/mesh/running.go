package mesh

import "sync"

// The running node's status registry, published process-wide so the control
// API can answer for the mesh without holding a reference to the outbound that
// built it.
//
// It is a single slot rather than a map: one running configuration owns one
// mesh, and a reload installs the replacement before the previous outbound
// stops. Publishing by identity (not by name) is what keeps a reload from
// having the outgoing mesh erase the incoming one's registry, which is the
// same trap the directory registry hit.
var (
	runningMu       sync.Mutex
	runningRegistry *StatusRegistry
)

// Publish makes [registry] the one the control API answers from.
func Publish(registry *StatusRegistry) {
	runningMu.Lock()
	runningRegistry = registry
	runningMu.Unlock()
}

func RegistryFor(id string, port int, directoryURL string) *StatusRegistry {
	if current := Running(); current != nil {
		current.mu.Lock()
		same := current.id == id && current.port == port && current.dirURL == directoryURL
		current.mu.Unlock()
		if same {
			return current
		}
	}
	registry := NewStatusRegistry(nil, directoryURL)
	registry.SetIdentity(id, "", port)
	return registry
}

// Running answers the published registry, or nil when no mesh is running. A
// reader must treat nil as "this node has no mesh", not as an error: a profile
// without a mesh block is a normal configuration.
func Running() *StatusRegistry {
	runningMu.Lock()
	defer runningMu.Unlock()
	return runningRegistry
}
