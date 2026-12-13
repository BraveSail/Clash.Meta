package meshclaims

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type State uint8

const (
	NotMine State = iota
	Claimed
	Guarded
	Unsettled
)

var (
	ErrExpired     = errors.New("mesh: authorization expired")
	ErrWithdrawn   = errors.New("mesh: membership withdrawn")
	ErrPending     = errors.New("mesh: awaiting an approved membership snapshot")
	ErrRecursive   = errors.New("mesh: recursive control or proxy path refused")
	ErrUnreachable = errors.New("mesh: direct peer unreachable")
)

type Member struct {
	AddressUntil         time.Time
	ID, UUID, Encryption string
	Addr                 netip.Addr
	Port                 int
	Credential           string
}
type View struct {
	ControlHost string
	ControlPort uint16
	Control     any
	Revoked     bool
	Bind        string
	Self, Scope string
	Names       map[string]string
	Members     map[string]Member
	Users       map[[16]byte]string
	Until       time.Time
	Blocked     map[uint16]bool
	Route       any
}

func Name(host string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
}
func (v *View) Check(id string) error {
	if v == nil || id == "" {
		return ErrWithdrawn
	}
	if v.Revoked {
		return ErrWithdrawn
	}
	if v.Until.IsZero() {
		return ErrPending
	}
	if !time.Now().Before(v.Until) {
		return ErrExpired
	}
	if _, ok := v.Members[id]; !ok {
		return ErrWithdrawn
	}
	return nil
}
func (v *View) Lookup(host string) (State, string, error) {
	if v == nil || len(host) == 0 {
		return NotMine, "", nil
	}
	id, ok := v.Names[Name(host)]
	if !ok {
		return NotMine, "", nil
	}
	if err := v.Check(id); err != nil {
		if errors.Is(err, ErrPending) {
			return Unsettled, id, err
		}
		return Guarded, id, err
	}
	return Claimed, id, nil
}
func (v *View) Authorization() string {
	if v == nil {
		return "disabled"
	}
	if v.Revoked {
		return "revoked"
	}
	if v.Until.IsZero() {
		return "pending"
	}
	if !time.Now().Before(v.Until) {
		return "expired"
	}
	return "approved"
}

func Current() *View        { return live.Load() }
func Owns(host string) bool { s, _, _ := Current().Lookup(host); return s != NotMine }
func CheckControl(host string) error {
	if Owns(host) {
		return ErrRecursive
	}
	return nil
}

var (
	live   atomic.Pointer[View]
	mu     sync.Mutex
	flows  = map[*flow]struct{}{}
	expiry *time.Timer
)

type flow struct {
	id, scope, uuid, key string
	conn                 io.Closer
	port                 uint16
}

func (f *flow) allowed(v *View) bool {
	if v.Check(f.id) != nil || v.Scope != f.scope || (f.port != 0 && blockedLocked(v, f.port)) {
		return false
	}
	m := v.Members[f.id]
	return f.uuid == m.UUID && f.key == m.Encryption
}

func Track(view *View, id string, port uint16, c io.Closer) (func(), error) {
	if port == 0 {
		return nil, ErrRecursive
	}
	return track(view, id, port, c)
}

func TrackRemote(view *View, id string, c io.Closer) (func(), error) {
	return track(view, id, 0, c)
}

func track(view *View, id string, port uint16, c io.Closer) (func(), error) {
	mu.Lock()
	defer mu.Unlock()
	if view != Current() {
		return nil, ErrWithdrawn
	}
	if err := view.Check(id); err != nil {
		return nil, err
	}
	if port != 0 && blockedLocked(view, port) {
		return nil, ErrRecursive
	}
	m := view.Members[id]
	f := &flow{id, view.Scope, m.UUID, m.Encryption, c, port}
	flows[f] = struct{}{}
	return func() { mu.Lock(); delete(flows, f); mu.Unlock() }, nil
}

func Publish(next *View) { swap(nil, next) }
func Withdraw(view *View) {
	if view == nil {
		return
	}
	next := *view
	next.Revoked = true
	next.Route = nil
	swap(view, &next)
}
func swap(expected, next *View) {
	mu.Lock()
	if expected != nil && expected != Current() {
		mu.Unlock()
		return
	}
	if expiry != nil {
		expiry.Stop()
		expiry = nil
	}
	live.Store(next)
	if next != nil && !next.Revoked && time.Until(next.Until) > 0 {
		expiry = time.AfterFunc(time.Until(next.Until), func() { expired := *next; expired.Route = nil; swap(next, &expired) })
	}
	var closeList []io.Closer
	for f := range flows {
		if !f.allowed(next) {
			delete(flows, f)
			closeList = append(closeList, f.conn)
		}
	}
	mu.Unlock()
	for _, c := range closeList {
		_ = c.Close()
	}
}

func CloseConnections() {
	mu.Lock()
	old := flows
	flows = map[*flow]struct{}{}
	mu.Unlock()
	for f := range old {
		_ = f.conn.Close()
	}
}

func (v *View) IsControl(host string, port uint16) bool {
	return v != nil && v.ControlHost != "" && v.ControlPort == port && v.ControlHost == Name(host)
}

var listeners = map[string]uint16{}

func ReserveAddress(kind, address string) {
	_, text, _ := net.SplitHostPort(address)
	port, _ := strconv.ParseUint(text, 10, 16)
	ReservePort(kind, int(port))
}

func ReservePort(kind string, port int) {
	mu.Lock()
	if port <= 0 || port > 65535 {
		delete(listeners, kind)
		mu.Unlock()
		return
	}
	listeners[kind] = uint16(port)
	var revoked []io.Closer
	for f := range flows {
		if f.port == uint16(port) {
			revoked = append(revoked, f.conn)
			delete(flows, f)
		}
	}
	mu.Unlock()
	for _, c := range revoked {
		_ = c.Close()
	}
}

func blockedLocked(view *View, port uint16) bool {
	if view != nil && view.Blocked[port] {
		return true
	}
	for _, reserved := range listeners {
		if reserved == port {
			return true
		}
	}
	return false
}

func (v *View) Blocks(port uint16) bool {
	mu.Lock()
	defer mu.Unlock()
	return blockedLocked(v, port)
}
