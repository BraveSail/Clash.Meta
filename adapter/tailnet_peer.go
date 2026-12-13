package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/mesh"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// TailnetPeerOption dials a peer whose underlay address changes. The inner
// `proxy` configuration supplies the protocol; its `server` and `port` are
// replaced with the address the directory reports for the peer.
type TailnetPeerOption struct {
	ExpectedUUID  string            `proxy:"expected-uuid,omitempty"`
	ExpectedUsers map[string]string `proxy:"expected-users,omitempty"`
	outbound.BasicOption
	Name string `proxy:"name"`
	// Peer is the device this outbound dials. A mesh entry that answers by
	// domain map alone has no single peer, so the field is optional here;
	// NewTailnetPeer refuses an entry that has neither.
	Peer string `proxy:"peer,omitempty"`
	Port int    `proxy:"port"`
	// DirectoryURL and DirectoryToken configure the directory this outbound
	// asks, with DirectoryID naming this node in it. A build that predates
	// these fields simply ignores them, so a shared profile can carry them
	// before every device is updated.
	DirectoryURL   string `proxy:"directory-url,omitempty"`
	DirectoryToken string `proxy:"directory-token,omitempty"`
	// DirectoryID is the id this device reports under. One profile runs on
	// every device, so the app computes it per device from what the machine
	// itself carries.
	DirectoryID string `proxy:"directory-id,omitempty"`
	// DirectoryUUID and DirectoryEncryption are the transport identity this
	// node reports: the VLESS user it listens as and the public half of the
	// key it listens with. They travel in the record so a peer can dial it
	// without a key the whole mesh shares.
	DirectoryUUID       string `proxy:"directory-uuid,omitempty"`
	DirectoryEncryption string `proxy:"directory-encryption,omitempty"`
	// DirectoryPeer is the name to ask the directory for; it defaults to [Peer],
	// which may be an address the directory does not know.
	DirectoryPeer string `proxy:"directory-peer,omitempty"`
	// Domains maps a name a connection may ask for to the directory record
	// that answers it, e.g. {"pc.lan": "a1b2c3d4e5f6"}. An entry configured
	// with it serves whichever device the requested name belongs to, so a
	// profile's rules can point at the mesh alone and no device has to be
	// named in the profile; a name that is not in the map falls back to
	// DirectoryPeer.
	Domains map[string]string `proxy:"domains,omitempty"`
	// DirectoryProxy is an HTTP proxy URL this outbound's directory requests
	// go through, for a device whose network cannot reach the directory
	// directly.
	DirectoryProxy string `proxy:"directory-proxy,omitempty"`
	// Hostname and OS are what this device reports itself as: the name the
	// machine carries (a phone's system host name is "localhost") and its
	// system with version. The app writes them per device, so one shared
	// profile carries its own values here.
	Hostname string `proxy:"hostname,omitempty"`
	OS       string `proxy:"os,omitempty"`
	// Heartbeat is how often the directory client this outbound shares reports
	// even when nothing changed, in seconds; the inline form of the directory
	// takes the same option as a `peer-directory` outbound would.
	Heartbeat int            `proxy:"heartbeat,omitempty"`
	Proxy     map[string]any `proxy:"proxy"`
}

// directoryID is the id this node reports under; it is empty when the app has
// not computed one yet.
func (o TailnetPeerOption) directoryID() string {
	return o.DirectoryID
}

type TailnetPeer struct {
	*outbound.Base

	option TailnetPeerOption
	direct C.Proxy
	// directory is this outbound's handle on the shared directory client, if one
	// was configured inline.
	directory *outbound.PeerDirectory
	// registry is this node's mesh status registry, shared by every entry the
	// block expanded into (see PublishIfAbsent).
	registry *mesh.StatusRegistry

	prototype C.Proxy
	owned     *MeshSession
	closeOnce sync.Once
}

func NewTailnetPeer(option TailnetPeerOption) (*TailnetPeer, error) {
	return newTailnetPeer(option, nil)
}

func newTailnetPeer(option TailnetPeerOption, session *MeshSession) (*TailnetPeer, error) {
	if strings.TrimSpace(option.Peer) == "" && len(option.Domains) == 0 {
		return nil, errors.New("tailnet-peer: peer is required unless domains maps the names it answers")
	}
	if option.Port <= 0 || option.Port > 65535 {
		return nil, fmt.Errorf("tailnet-peer: invalid port %d", option.Port)
	}
	if len(option.Proxy) == 0 {
		return nil, errors.New("tailnet-peer: proxy is required")
	}
	if option.DirectoryURL == "" {
		return nil, fmt.Errorf("tailnet-peer: %s needs directory-url, the peer directory that names this node", option.Name)
	}
	peer := &TailnetPeer{
		Base: outbound.NewBase(outbound.BaseOption{
			Name:         option.Name,
			Addr:         option.Peer,
			Type:         C.TailnetPeer,
			ProviderName: option.ProviderName,
			UDP:          true,
		}),
		option: option,
		direct: NewProxy(outbound.NewDirect()),
	}
	prototype, err := peer.buildInner(outbound.Endpoint{})
	if err != nil {
		return nil, err
	}
	peer.prototype = prototype
	if session == nil {
		session = &MeshSession{}
		peer.owned = session
	}
	if option.directoryID() == "" {
		// The profile asks for the directory but this device was never told
		// which node it is: say so instead of quietly resolving somewhere else.
		log.Warnln("tailnet-peer: %s configures a directory but this device has no id for it", option.Name)
	} else {
		directory, err := session.directory(outbound.PeerDirectoryOption{
			Name:       option.Name + " directory",
			URL:        option.DirectoryURL,
			Token:      option.DirectoryToken,
			UUID:       option.DirectoryUUID,
			Encryption: option.DirectoryEncryption,
			ID:         option.directoryID(),
			Port:       option.Port,
			Heartbeat:  option.Heartbeat,
			ViaProxy:   option.DirectoryProxy,
			Hostname:   option.Hostname,
			OS:         option.OS,
		})
		if err != nil {
			return nil, err
		}
		peer.directory = directory
	}
	peer.registry = session.registry
	if peer.owned != nil {
		peer.owned.Activate()
	}
	return peer, nil
}

func (t *TailnetPeer) buildInner(ep outbound.Endpoint) (C.Proxy, error) {
	mapping := make(map[string]any, len(t.option.Proxy)+4)
	for k, v := range t.option.Proxy {
		mapping[k] = v
	}
	if ep.Addr == "" {
		ep.Addr = "0.0.0.0"
	}
	if ep.Port == 0 {
		ep.Port = t.option.Port
	}
	mapping["server"], mapping["port"] = ep.Addr, ep.Port
	if ep.UUID != "" {
		mapping["uuid"] = ep.UUID
	}
	if ep.Encryption != "" {
		mapping["encryption"] = ep.Encryption
	}
	if _, ok := mapping["name"]; !ok {
		mapping["name"] = t.option.Name + " (inner)"
	}
	return ParseProxy(mapping)
}

func (t *TailnetPeer) resolve(ctx context.Context, host string) (string, outbound.Endpoint, error) {
	key := t.recordKey(host)
	if key == "" || t.directory == nil {
		return "", outbound.Endpoint{}, errors.New("mesh: missing peer or directory")
	}
	expect := t.option.ExpectedUUID
	if t.option.ExpectedUsers != nil {
		expect = t.option.ExpectedUsers[key]
	}
	ep, err := t.directory.ResolveEndpoint(ctx, key, expect)
	if t.registry != nil {
		if err != nil {
			t.registry.NotePeerError(key, err)
		} else {
			t.registry.NotePeerAnswer(key, ep.PeerAnswer)
		}
	}
	return key, ep, err
}

func (t *TailnetPeer) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	key, ep, err := t.resolve(ctx, requestedHost(m))
	if err != nil {
		return nil, err
	}
	if ep.Self {
		conn, err := t.dialLocalService(ctx, m)
		if err != nil {
			conn, err = t.direct.DialContext(ctx, m)
		}
		if err != nil {
			return nil, err
		}
		return t.countConnection(key, conn), nil
	}
	proxy, err := t.buildInner(ep)
	if err != nil {
		return nil, err
	}
	conn, err := proxy.DialContext(ctx, peerServiceMetadata(m))
	if err != nil {
		_ = proxy.Close()
		t.directory.ForgetEndpoint(key, ep)
		t.noteDialFailure(key, err)
		return nil, err
	}
	return t.countConnection(key, conn), nil
}

func (t *TailnetPeer) countConnection(key string, conn C.Conn) C.Conn {
	if t.registry == nil {
		return conn
	}
	return &countedConn{Conn: conn, release: t.registry.NoteDial(key)}
}

func (t *TailnetPeer) noteDialFailure(key string, err error) {
	if t.registry != nil {
		t.registry.NoteDialFailure(key)
	}
	if err != nil {
		log.Debugln("[Mesh] %s could not be reached: %v", key, err)
	}
}

// countedConn releases the registry's connection count when the connection
// closes. Close is the only place a connection ends, and a double Close must not
// report two connections ending: the registry's release is idempotent, so this
// stays a plain delegation.
type countedConn struct {
	C.Conn
	release func()
}

func (c *countedConn) AddRef(ref any) {
	if hold, ok := c.Conn.(outbound.AddRef); ok {
		hold.AddRef(ref)
	}
}

// Forward pending handshakes for server-first protocols.
func (c *countedConn) NeedHandshake() bool {
	return N.NeedHandshake(c.Conn)
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// requestedHost is the name a connection asked for, lower case, or empty when
// it has none (an IP, or a connection that never carried a name). It is what a
// mesh entry maps to a device: the rule chose the entry, and the name the
// caller used is what decides which device serves it.
func requestedHost(metadata *C.Metadata) string {
	if metadata == nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(metadata.Host)), ".")
}

// recordKey is the directory record this connection should be resolved
// through: the device that claimed the requested name, when the entry was
// given a mapping for it, and the configured peer otherwise. A name the map
// does not know is not an error - a profile may address a device by its own
// name, and only names someone mapped are guaranteed to be there.
func (t *TailnetPeer) recordKey(host string) string {
	if host == "" || len(t.option.Domains) == 0 {
		return t.directoryNameKey()
	}
	if id, ok := t.option.Domains[host]; ok && id != "" {
		return id
	}
	return t.directoryNameKey()
}

// dialLocalService reaches a service that runs on this node. The destination of
// such a connection is this node's own tailnet address, and dialing it as it
// stands would route the connection back into the rule that chose this
// outbound; the service is listening on the loopback address with the same port.
func (t *TailnetPeer) dialLocalService(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if metadata == nil || metadata.DstPort == 0 {
		return nil, errors.New("tailnet-peer: no port to dial on this node")
	}
	var lastErr error
	// IPv4 first: a box's web server commonly binds only its LAN address, and
	// the loopback that answers is then 127.0.0.1 - reaching it through the
	// NAT rule the box already carries. Trying ::1 first made every connection
	// to such a service wait out a refused IPv6 connect, which on this box was
	// an extra second per request; the connection itself took milliseconds.
	for _, loopback := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")} {
		local := *metadata
		local.Host = ""
		local.DstIP = loopback
		conn, err := t.direct.DialContext(ctx, &local)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (t *TailnetPeer) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	key, ep, err := t.resolve(ctx, requestedHost(m))
	if err != nil {
		return nil, err
	}
	proxy := t.direct
	if !ep.Self {
		proxy, err = t.buildInner(ep)
		if err != nil {
			return nil, err
		}
	}
	conn, err := proxy.ListenPacketContext(ctx, peerServiceMetadata(m))
	if err != nil && !ep.Self {
		_ = proxy.Close()
		t.directory.ForgetEndpoint(key, ep)
		t.noteDialFailure(key, err)
	}
	return conn, err
}

func (t *TailnetPeer) directoryNameKey() string {
	if t.option.DirectoryPeer != "" {
		return t.option.DirectoryPeer
	}
	return t.option.Peer
}

func (t *TailnetPeer) resolveForEcho(ctx context.Context, m *C.Metadata) (string, bool, error) {
	_, ep, err := t.resolve(ctx, requestedHost(m))
	return ep.Addr, ep.Self, err
}

func (t *TailnetPeer) Addr() string                     { return t.option.Peer }
func (t *TailnetPeer) SupportUDP() bool                 { return t.prototype.SupportUDP() }
func (t *TailnetPeer) SupportUOT() bool                 { return t.prototype.SupportUOT() }
func (t *TailnetPeer) IsL3Protocol(m *C.Metadata) bool  { return t.prototype.IsL3Protocol(m) }
func (t *TailnetPeer) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func (t *TailnetPeer) Close() error {
	t.closeOnce.Do(func() {
		if t.owned != nil {
			t.owned.Close()
		}
		if t.prototype != nil {
			_ = t.prototype.Close()
		}
		if t.direct != nil {
			_ = t.direct.Close()
		}
	})
	return nil
}

func peerServiceMetadata(metadata *C.Metadata) *C.Metadata {
	if metadata == nil {
		return nil
	}
	local := *metadata
	local.Host = "127.0.0.1"
	local.DstIP = netip.MustParseAddr("127.0.0.1")
	return &local
}
