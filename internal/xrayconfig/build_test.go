package xrayconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rigby-Foundation/Kage/internal/models"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	rsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/tun"
	"google.golang.org/protobuf/encoding/protowire"
)

func testRequest() Request {
	profile := models.Profile{ID: "server", Name: "SOCKS", ConfigLink: "socks5://user:pass@203.0.113.1:1080"}
	return Request{Profile: profile, Profiles: []models.Profile{profile}, Settings: models.DefaultSettings(), DisableTUN: true}
}

func startRouter(t *testing.T, result Result) routing.Router {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(result.JSON, &root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "routing.lua")
	if err := os.WriteFile(path, []byte(result.Script), 0o600); err != nil {
		t.Fatal(err)
	}
	root["routing"] = map[string]any{"script": path}
	data, _ := json.Marshal(root)
	config, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := xcore.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance.GetFeature(routing.RouterType()).(routing.Router)
}

func TestNativeRoutingPreservesLogicalRulesAndInversion(t *testing.T) {
	request := testRequest()
	request.Settings.RoutingRules = []models.RoutingRule{
		{ID: "logical", Kind: models.SourceLogical, Mode: models.LogicalAnd, Action: models.ActionBlock, Conditions: []models.RoutingCondition{{Kind: models.SourceDomains, Values: []string{"blocked.example"}}, {Kind: models.SourcePort, Values: []string{"80-90"}}}},
		{ID: "inverted", Kind: models.SourceDomains, Invert: true, Values: []string{"allowed.example"}, Action: models.ActionDirect},
	}
	result, err := Build(request)
	if err != nil {
		t.Fatal(err)
	}
	router := startRouter(t, result)
	for _, test := range []struct {
		host           string
		port           uint16
		outbound, rule string
	}{
		{"blocked.example", 80, "block", "0"},
		{"blocked.example", 443, "direct", "1"},
		{"allowed.example", 443, "proxy", "2"},
	} {
		ctx := &rsession.Context{Inbound: &session.Inbound{Tag: MixedTag}, Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress(test.host), xnet.Port(test.port))}}
		route, err := router.PickRoute(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if route.GetOutboundTag() != test.outbound || route.GetRuleTag() != test.rule {
			t.Errorf("%s:%d => %s/%s, want %s/%s", test.host, test.port, route.GetOutboundTag(), route.GetRuleTag(), test.outbound, test.rule)
		}
	}
}

func TestConfigurationUsesOnlyNativeXray(t *testing.T) {
	request := testRequest()
	request.DisableTUN = false
	request.MixedPort = 10808
	result, err := Build(request)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Inbounds  []struct{ Protocol string }
		Outbounds []map[string]any
	}
	if err = json.Unmarshal(result.JSON, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Inbounds) != 2 || config.Inbounds[0].Protocol != "tun" || config.Inbounds[1].Protocol != "socks" {
		t.Fatalf("inbounds: %+v", config.Inbounds)
	}
	for _, outbound := range config.Outbounds {
		if _, old := outbound["type"]; old {
			t.Fatal("non-Xray outbound survived")
		}
	}
}

func TestMobileTUNHasExplicitNameForProvidedDescriptor(t *testing.T) {
	for _, platform := range []string{"android", "ios"} {
		t.Run(platform, func(t *testing.T) {
			inbounds := buildInbounds(models.DefaultSettings(), 10808, true, platform)
			options := inbounds[0]["settings"].(map[string]any)
			if options["name"] != "kage" {
				t.Fatal("mobile TUN must skip Xray's sandbox-restricted interface discovery")
			}
			for _, key := range []string{"autoSystemRoutingTable", "autoOutboundsInterface", "autoSystemDnsToGateway", "autoSystemWfpBlockLeak"} {
				if _, exists := options[key]; exists {
					t.Fatalf("mobile TUN cannot manage desktop interface options: %s", key)
				}
			}
			data, err := json.Marshal(options)
			if err != nil {
				t.Fatal(err)
			}
			var config conf.TunConfig
			if err := json.Unmarshal(data, &config); err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if err != nil {
				t.Fatal(err)
			}
			if built.(*tun.Config).Name != "kage" {
				t.Fatal("native Xray replaced the provided mobile TUN name")
			}
			if len(inbounds) != 2 || inbounds[1]["protocol"] != "socks" {
				t.Fatal("mobile proxy listener was lost")
			}
		})
	}
}

func TestUnavailableRuleListFailsInsteadOfBroadeningRouting(t *testing.T) {
	request := testRequest()
	request.Settings.RoutingRules = []models.RoutingRule{{ID: "block-list", Kind: models.SourceRuleSet, Values: []string{"https://example.com/block.srs"}, Action: models.ActionBlock}}
	if _, err := Build(request); err == nil {
		t.Fatal("a missing block list must not silently disappear")
	}
}

func TestNativeProtocolConfigurationsConstruct(t *testing.T) {
	for _, link := range []string{
		"vless://11111111-2222-3333-4444-555555555555@reality.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=MRCLmc0aZOhWpNsFPMHqYVCbHrJMuwQ5tDcWbXqIxSs&sid=0123abcd&type=tcp&flow=xtls-rprx-vision",
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?encryption=none&security=tls&type=xhttp&path=%2Fdl&host=cdn.example.com&mode=stream-one",
		"trojan://password@grpc.example.com:443?sni=grpc.example.com&type=grpc&serviceName=tg",
		"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example.com:8388",
	} {
		t.Run(link[:strings.Index(link, ":")], func(t *testing.T) {
			request := testRequest()
			request.Profile.ConfigLink = link
			request.Settings.TLSFragment, request.Settings.TLSMixedSNICase = true, true
			result, err := Build(request)
			if err != nil {
				t.Fatal(err)
			}
			startRouter(t, result)
		})
	}
}

func TestNativeWildcardDoesNotBroadenToTheParentDomain(t *testing.T) {
	request := testRequest()
	request.Settings.RoutingRules = []models.RoutingRule{{ID: "subdomains", Kind: models.SourceDomains, Values: []string{"*.example.com"}, Action: models.ActionBlock}}
	result, err := Build(request)
	if err != nil {
		t.Fatal(err)
	}
	router := startRouter(t, result)
	for host, want := range map[string]string{"example.com": ExitTag, "child.example.com": "block"} {
		ctx := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress(host), 443)}}
		route, err := router.PickRoute(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if route.GetOutboundTag() != want {
			t.Errorf("%s went to %s, want %s", host, route.GetOutboundTag(), want)
		}
	}
}

func TestNativeDNSRoutingDoesNotLoopIntoItself(t *testing.T) {
	result, err := Build(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	router := startRouter(t, result)
	for inbound, want := range map[string]string{"dns-bootstrap": DirectTag, "dns-query": ExitTag, TunTag: "dns-out"} {
		ctx := &rsession.Context{Inbound: &session.Inbound{Tag: inbound}, Outbound: &session.Outbound{Target: xnet.UDPDestination(xnet.IPAddress([]byte{1, 1, 1, 1}), 53)}}
		route, err := router.PickRoute(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if route.GetOutboundTag() != want {
			t.Errorf("%s went to %s, want %s", inbound, route.GetOutboundTag(), want)
		}
	}
}

func TestNativeKillSwitchStartsWithoutAnyProxyEngine(t *testing.T) {
	result, err := Lockdown(models.DefaultSettings(), "")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	_ = json.Unmarshal(result.JSON, &config)
	delete(config, "inbounds")
	result.JSON, _ = json.Marshal(config)
	router := startRouter(t, result)
	ctx := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.IPAddress([]byte{203, 0, 113, 22}), 443)}}
	route, err := router.PickRoute(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if route.GetOutboundTag() != "drop" {
		t.Fatal("kill switch allowed internet traffic")
	}
}

func appendProtoBytes(b []byte, num protowire.Number, value []byte) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, value)
}

func appendProtoVarint(b []byte, num protowire.Number, value uint64) []byte {
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, value)
}

func buildTestGeoIPDat(entries map[string][]string) []byte {
	var list []byte
	for code, cidrs := range entries {
		entry := appendProtoBytes(nil, 1, []byte(code))
		for _, raw := range cidrs {
			prefix := netip.MustParsePrefix(raw)
			cidr := appendProtoBytes(nil, 1, prefix.Addr().AsSlice())
			cidr = appendProtoVarint(cidr, 2, uint64(prefix.Bits()))
			entry = appendProtoBytes(entry, 2, cidr)
		}
		list = appendProtoBytes(list, 1, entry)
	}
	return list
}

func buildTestGeoSiteDat(entries map[string][]struct {
	kind  uint64
	value string
	attr  string
}) []byte {
	var list []byte
	for code, domains := range entries {
		entry := appendProtoBytes(nil, 1, []byte(code))
		for _, item := range domains {
			dom := appendProtoVarint(nil, 1, item.kind)
			dom = appendProtoBytes(dom, 2, []byte(item.value))
			if item.attr != "" {
				dom = appendProtoBytes(dom, 3, appendProtoBytes(nil, 1, []byte(item.attr)))
			}
			entry = appendProtoBytes(entry, 2, dom)
		}
		list = appendProtoBytes(list, 1, entry)
	}
	return list
}

func TestNativeGeoIPAndGeoSiteLoadDirectlyFromAssetDir(t *testing.T) {
	assetDir := t.TempDir()
	// Give RU 500 CIDRs (well above gopher-lua's 250-register limit if expanded).
	ruCIDRs := make([]string, 500)
	for i := range ruCIDRs {
		ruCIDRs[i] = fmt.Sprintf("198.%d.%d.0/24", 18+(i/250), i%250)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "builtin-geoip.dat"), buildTestGeoIPDat(map[string][]string{
		"RU": ruCIDRs,
		"US": {"203.0.113.0/24"},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "geosite.dat"), buildTestGeoSiteDat(map[string][]struct {
		kind  uint64
		value string
		attr  string
	}{
		"GOOGLE": {
			{kind: 2, value: "google.com"},
			{kind: 3, value: "www.google.cn", attr: "cn"},
		},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_LOCATION_ASSET", assetDir)

	request := testRequest()
	request.GeoAssets = map[string]string{
		models.SourceGeoIP:   "builtin-geoip.dat",
		models.SourceGeoSite: "geosite.dat",
	}
	request.Settings.RoutingRules = []models.RoutingRule{
		{ID: "ru", Kind: models.SourceGeoIP, Values: []string{"ru"}, Action: models.ActionDirect},
		{ID: "gcn", Kind: models.SourceGeoSite, Values: []string{"google@cn"}, Action: models.ActionBlock},
	}
	result, err := Build(request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.Script, "ext:builtin-geoip.dat:ru") || !strings.Contains(result.Script, "ext:geosite.dat:google@cn") {
		t.Fatalf("expected native ext: references in Lua script:\n%s", result.Script)
	}
	router := startRouter(t, result)

	ruCtx := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.IPAddress([]byte{198, 19, 249, 42}), 443)}}
	if route, err := router.PickRoute(ruCtx); err != nil || route.GetOutboundTag() != DirectTag {
		t.Fatalf("RU IP => %v (%v), want %s", route, err, DirectTag)
	}
	usCtx := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.IPAddress([]byte{203, 0, 113, 5}), 443)}}
	if route, err := router.PickRoute(usCtx); err != nil || route.GetOutboundTag() != ExitTag {
		t.Fatalf("US IP => %v (%v), want %s", route, err, ExitTag)
	}
	gcnCtx := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress("www.google.cn"), 443)}}
	if route, err := router.PickRoute(gcnCtx); err != nil || route.GetOutboundTag() != "block" {
		t.Fatalf("google@cn => %v (%v), want block", route, err)
	}
	gcomCtx := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress("www.google.com"), 443)}}
	if route, err := router.PickRoute(gcomCtx); err != nil || route.GetOutboundTag() != ExitTag {
		t.Fatalf("google.com (not @cn) => %v (%v), want %s", route, err, ExitTag)
	}
}

func TestLargeRuleListsDoNotHitLuaRegisterLimit(t *testing.T) {
	cidrs := make([]string, 600)
	domains := make([]string, 600)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("198.%d.%d.0/24", 18+(i/250), i%250)
		domains[i] = fmt.Sprintf("site-%d.example.test", i)
	}
	listPath := filepath.Join(t.TempDir(), "large.json")
	payload, _ := json.Marshal(map[string]any{
		"version": 3,
		"rules":   []any{map[string]any{"ip_cidr": cidrs, "domain_suffix": domains}},
	})
	if err := os.WriteFile(listPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	const listURL = "https://example.test/large.txt"
	request := testRequest()
	request.RuleLists = map[string]RuleList{listURL: {Path: listPath}}
	request.Settings.RoutingRules = []models.RoutingRule{
		{ID: "large", Kind: models.SourceRuleSet, Values: []string{listURL}, Action: models.ActionDirect},
	}
	result, err := Build(request)
	if err != nil {
		t.Fatal(err)
	}
	router := startRouter(t, result)

	for _, ctx := range []*rsession.Context{
		{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.IPAddress([]byte{198, 18, 0, 1}), 443)}},
		{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.IPAddress([]byte{198, 20, 99, 1}), 443)}},
		{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress("sub.site-0.example.test"), 443)}},
		{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress("sub.site-599.example.test"), 443)}},
	} {
		route, err := router.PickRoute(ctx)
		if err != nil || route.GetOutboundTag() != DirectTag {
			t.Fatalf("large rule match %v => %v (%v), want %s", ctx.Outbound.Target, route, err, DirectTag)
		}
	}
	miss := &rsession.Context{Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress("other.example.net"), 443)}}
	if route, err := router.PickRoute(miss); err != nil || route.GetOutboundTag() != ExitTag {
		t.Fatalf("non-matching host => %v (%v), want %s", route, err, ExitTag)
	}
}

func TestWindowsTUNOmitsWFPBlockLeak(t *testing.T) {
	inbounds := buildInbounds(models.DefaultSettings(), 10808, true, "windows")
	options := inbounds[0]["settings"].(map[string]any)
	if options["name"] != "NuggetVPN" {
		t.Fatalf("unexpected Windows TUN name: %v", options["name"])
	}
	if _, exists := options["autoSystemWfpBlockLeak"]; exists {
		t.Fatalf("Windows TUN must not enable autoSystemWfpBlockLeak by default: %v", options["autoSystemWfpBlockLeak"])
	}
}

func TestDNSQueryAndCGNATRouting(t *testing.T) {
	// With Default=Direct or Default=Block, public DNS queries still travel via
	// the VPN tunnel (avoiding ISP UDP-53 drops/poisoning and block blackholing),
	// while Tailscale/CGNAT peers (100.64.0.0/10) stay direct.
	for _, defaultAction := range []string{models.ActionDirect, models.ActionBlock} {
		request := testRequest()
		request.Settings.DefaultAction = defaultAction
		result, err := Build(request)
		if err != nil {
			t.Fatal(err)
		}
		router := startRouter(t, result)
		dnsCtx := &rsession.Context{
			Inbound:  &session.Inbound{Tag: "dns-query"},
			Outbound: &session.Outbound{Target: xnet.UDPDestination(xnet.IPAddress([]byte{1, 1, 1, 1}), 53)},
		}
		if route, err := router.PickRoute(dnsCtx); err != nil || route.GetOutboundTag() != ExitTag {
			t.Fatalf("default=%s: dns-query => %v (%v), want %s", defaultAction, route, err, ExitTag)
		}
		tsCtx := &rsession.Context{
			Inbound:  &session.Inbound{Tag: TunTag},
			Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.IPAddress([]byte{100, 100, 10, 5}), 443)},
		}
		if route, err := router.PickRoute(tsCtx); err != nil || route.GetOutboundTag() != DirectTag {
			t.Fatalf("default=%s: CGNAT/Tailscale peer => %v (%v), want %s", defaultAction, route, err, DirectTag)
		}
	}

	// A private/LAN DNS server goes direct because the remote proxy cannot reach it.
	request := testRequest()
	request.Settings.DNS = "192.168.1.1"
	result, err := Build(request)
	if err != nil {
		t.Fatal(err)
	}
	router := startRouter(t, result)
	dnsCtx := &rsession.Context{
		Inbound:  &session.Inbound{Tag: "dns-query"},
		Outbound: &session.Outbound{Target: xnet.UDPDestination(xnet.IPAddress([]byte{192, 168, 1, 1}), 53)},
	}
	if route, err := router.PickRoute(dnsCtx); err != nil || route.GetOutboundTag() != DirectTag {
		t.Fatalf("private DNS => %v (%v), want %s", route, err, DirectTag)
	}
}
