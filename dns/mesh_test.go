package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/meshclaims"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	icontext "github.com/metacubex/mihomo/context"

	D "github.com/miekg/dns"
)

func TestMeshBeforeHostsFakeSkipperAndUpstream(t *testing.T) {
	view := &meshclaims.View{Names: map[string]string{"phone.test": "a", "retired.test": ""}, Until: time.Now().Add(time.Hour), Members: map[string]meshclaims.Member{"a": {ID: "a"}}}
	meshclaims.Publish(view)
	defer meshclaims.Publish(nil)
	pool, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.18.0.1/16"), Size: 16})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []C.DNSMode{C.DNSFakeIP, C.DNSMapping, C.DNSNormal} {
		mapper := NewEnhancer(EnhancerConfig{EnhancedMode: mode, FakeIPPool: pool, FakeIPSkipper: &fakeip.Skipper{Mode: C.FilterWhiteList}, UseHosts: true})
		h := newHandler(nil, mapper)
		for _, name := range []string{"PHONE.test.", "retired.test."} {
			for _, typ := range []uint16{D.TypeA, D.TypeAAAA, D.TypeTXT, D.TypeHTTPS, D.TypeCNAME, D.TypeMX} {
				q := new(D.Msg).SetQuestion(name, typ)
				r, e := h(icontext.NewDNSContext(context.Background()), q)
				if e != nil {
					t.Fatal(e)
				}
				if name == "retired.test." {
					if r.Rcode != D.RcodeServerFailure {
						t.Fatal("old domain leaked")
					}
					continue
				}
				if typ == D.TypeA {
					ip, ok := netip.AddrFromSlice(r.Answer[0].(*D.A).A)
					host, found := mapper.FindHostByIP(ip.Unmap())
					if !ok || !found || host != "phone.test" {
						t.Fatal("broken reverse map", host)
					}
				} else if len(r.Answer) > 0 {
					t.Fatal("unexpected public answer")
				}
			}
		}
	}
	if _, e := resolver.LookupIP(context.Background(), "phone.test"); !errors.Is(e, meshclaims.ErrRecursive) {
		t.Fatal(e)
	}
	r := newAnsweringResolver("udp://192.0.2.1")
	if _, e := r.ExchangeContext(context.Background(), new(D.Msg).SetQuestion("phone.test.", D.TypeA)); !errors.Is(e, meshclaims.ErrRecursive) {
		t.Fatal(e)
	}
	if _, e := r.ExchangeContext(context.Background(), new(D.Msg).SetQuestion("public.test.", D.TypeA)); e != nil {
		t.Fatal(e)
	}
	next := *view
	next.Until = time.Time{}
	meshclaims.Publish(&next)
	if state, _, _ := next.Lookup("phone.test"); state != meshclaims.Unsettled {
		t.Fatal(state)
	}
}
