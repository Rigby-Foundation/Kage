package core

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/tun"
)

func TestSelectWindowsOutboundPrefersBestMetricNotWifi(t *testing.T) {
	routes := []windowsRouteCandidate{
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 10, IfaceLUID: 100,
			IfaceName: "NuggetVPN", IfaceDesc: "Wintun Userspace Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 0, HasUsableV4: true,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 11, IfaceLUID: 110,
			IfaceName: "NuggetVPN 2", IfaceDesc: "Wintun Userspace Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 0, HasUsableV4: true,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 12, IfaceLUID: 120,
			IfaceName: "Ethernet", IfaceDesc: "Realtek PCIe GbE Family Controller", IfType: 6,
			OperUp: true, TotalMetric: 25, HasGateway: true, HasUsableV4: true,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 15, IfaceLUID: 150,
			IfaceName: "Wi-Fi", IfaceDesc: "Intel Wi-Fi 6E AX211", IfType: 71,
			OperUp: true, TotalMetric: 55, HasGateway: true, HasUsableV4: true,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 20, IfaceLUID: 200,
			IfaceName: "Tailscale", IfaceDesc: "Tailscale Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 5, HasUsableV4: true,
		},
	}

	plan := selectWindowsOutbound(routes, "NuggetVPN", windowsOutboundPlan{}, map[uint32]bool{12: true, 15: true, 20: true})
	if plan.DefaultV4 != 12 {
		t.Fatalf("DefaultV4 = %d, want 12 (Ethernet metric 25 over Wi-Fi 55 and Tailscale virtual)", plan.DefaultV4)
	}
}

func TestSelectWindowsOutboundHandlesDualFamilyTailscaleAndBlips(t *testing.T) {
	routes := []windowsRouteCandidate{
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 12, IfaceLUID: 120,
			IfaceName: "Ethernet", IfaceDesc: "Intel Ethernet", IfType: 6,
			OperUp: true, TotalMetric: 25, HasGateway: true, HasUsableV4: true,
		},
		// Link-local/ULA-only IPv6 RA on Ethernet must NOT count as global IPv6.
		{
			Prefix: netip.MustParsePrefix("::/0"), IfaceIndex: 12, IfaceLUID: 120,
			IfaceName: "Ethernet", IfaceDesc: "Intel Ethernet", IfType: 6,
			OperUp: true, TotalMetric: 10, HasGateway: true, HasGlobalV6: false,
		},
		{
			Prefix: netip.MustParsePrefix("::/0"), IfaceIndex: 15, IfaceLUID: 150,
			IfaceName: "Wi-Fi", IfaceDesc: "Intel Wi-Fi", IfType: 71,
			OperUp: true, TotalMetric: 40, HasGateway: true, HasGlobalV6: true,
		},
		// Tailscale specific private/CGNAT routes must route Tailscale peers and MagicDNS to Tailscale.
		{
			Prefix: netip.MustParsePrefix("100.64.0.0/10"), IfaceIndex: 20, IfaceLUID: 200,
			IfaceName: "Tailscale", IfaceDesc: "Tailscale Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 5, HasUsableV4: true,
		},
		{
			Prefix: netip.MustParsePrefix("fd7a:115c:a1e0::/48"), IfaceIndex: 20, IfaceLUID: 200,
			IfaceName: "Tailscale", IfaceDesc: "Tailscale Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 5,
		},
		// Broad/public routes on virtual adapters (2000::/3, 0.0.0.0/1, public /16) must not hijack websites.
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/1"), IfaceIndex: 25, IfaceLUID: 250,
			IfaceName: "OtherVPN", IfaceDesc: "OpenVPN TAP", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 1, HasUsableV4: true,
		},
		{
			Prefix: netip.MustParsePrefix("2000::/3"), IfaceIndex: 26, IfaceLUID: 260,
			IfaceName: "Teredo", IfaceDesc: "Microsoft Teredo Tunneling Adapter", IfType: winIfTypeTunnel,
			OperUp: true, TotalMetric: 1,
		},
		{
			Prefix: netip.MustParsePrefix("104.21.0.0/16"), IfaceIndex: 25, IfaceLUID: 250,
			IfaceName: "OtherVPN", IfaceDesc: "OpenVPN TAP", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 1,
		},
	}

	up := map[uint32]bool{12: true, 15: true, 20: true, 25: true, 26: true}
	plan := selectWindowsOutbound(routes, "NuggetVPN", windowsOutboundPlan{}, up)

	if plan.DefaultV4 != 12 || plan.DefaultV6 != 15 {
		t.Fatalf("got defaults v4=%d v6=%d, want 12 and 15", plan.DefaultV4, plan.DefaultV6)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("1.1.1.1")); got != 12 {
		t.Fatalf("public IPv4 => %d, want 12 (not split-default /1)", got)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("104.21.94.129")); got != 12 {
		t.Fatalf("public Cloudflare IPv4 => %d, want 12 (not virtual adapter)", got)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("2606:4700::1111")); got != 15 {
		t.Fatalf("public IPv6 => %d, want 15 (not Teredo 2000::/3)", got)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("100.100.100.100")); got != 20 {
		t.Fatalf("Tailscale MagicDNS v4 => %d, want 20", got)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("fd7a:115c:a1e0::53")); got != 20 {
		t.Fatalf("Tailscale MagicDNS v6 => %d, want 20", got)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("127.0.0.1")); got != 0 {
		t.Fatalf("loopback => %d, want 0", got)
	}

	// Transient blip with no default routes keeps previous interface while it stays up.
	blipped := selectWindowsOutbound(nil, "NuggetVPN", plan, map[uint32]bool{12: true})
	if blipped.DefaultV4 != 12 {
		t.Fatalf("expected DefaultV4=12 preserved while still up, got %d", blipped.DefaultV4)
	}
	if blipped.DefaultV6 != 0 {
		t.Fatalf("expected DefaultV6=0 once interface 15 went down, got %d", blipped.DefaultV6)
	}
}

func TestApplyWindowsTUNConfigDisablesXrayAutoOutboundAndHandlesIPv6AndMTU(t *testing.T) {
	makeRoot := func(mtu int) map[string]any {
		raw, _ := json.Marshal(map[string]any{
			"inbounds": []any{
				map[string]any{
					"tag":      "tun-in",
					"protocol": "tun",
					"settings": map[string]any{
						"name":                   "NuggetVPN",
						"MTU":                    mtu,
						"gateway":                []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
						"dns":                    []string{"172.19.0.2"},
						"autoSystemRoutingTable": []string{"0.0.0.0/0", "::/0"},
						"autoOutboundsInterface": "auto",
					},
				},
			},
			"dns": map[string]any{
				"tag":           "dns-query",
				"queryStrategy": "UseIP",
			},
		})
		var root map[string]any
		if err := json.Unmarshal(raw, &root); err != nil {
			t.Fatal(err)
		}
		return root
	}

	// IPv4-only host (hasV6 = false) with default MTU 9000.
	rootV4 := makeRoot(9000)
	tunName, route4, route6, found := applyWindowsTUNConfig(rootV4, false)
	if !found || tunName != "NuggetVPN" || !route4 || route6 {
		t.Fatalf("got tunName=%q route4=%v route6=%v found=%v", tunName, route4, route6, found)
	}
	settingsJSON, err := json.Marshal(rootV4["inbounds"].([]any)[0].(map[string]any)["settings"])
	if err != nil {
		t.Fatal(err)
	}
	var tunConf conf.TunConfig
	if err := json.Unmarshal(settingsJSON, &tunConf); err != nil {
		t.Fatal(err)
	}
	builtMsg, err := tunConf.Build()
	if err != nil {
		t.Fatal(err)
	}
	built := builtMsg.(*tun.Config)
	if built.AutoOutboundsInterface != "" {
		t.Fatalf("Xray AutoOutboundsInterface = %q, want empty string (not defaulted back to auto)", built.AutoOutboundsInterface)
	}
	if built.MTU != 1500 {
		t.Fatalf("Windows Wintun MTU = %d, want capped 1500", built.MTU)
	}
	if !slices.Equal(built.Gateway, []string{"172.19.0.1/30"}) {
		t.Fatalf("IPv4-only gateway = %v", built.Gateway)
	}
	if !slices.Equal(built.AutoSystemRoutingTable, []string{"0.0.0.0/0"}) {
		t.Fatalf("IPv4-only routing table = %v", built.AutoSystemRoutingTable)
	}
	if got := rootV4["dns"].(map[string]any)["queryStrategy"]; got != "UseIPv4" {
		t.Fatalf("IPv4-only DNS queryStrategy = %v, want UseIPv4", got)
	}

	// Dual-stack host (hasV6 = true) with explicit lower MTU 1400.
	rootV6 := makeRoot(1400)
	_, route4, route6, found = applyWindowsTUNConfig(rootV6, true)
	if !found || !route4 || !route6 {
		t.Fatalf("dual-stack host: route4=%v route6=%v found=%v", route4, route6, found)
	}
	settingsJSON, _ = json.Marshal(rootV6["inbounds"].([]any)[0].(map[string]any)["settings"])
	var tunConfV6 conf.TunConfig
	if err := json.Unmarshal(settingsJSON, &tunConfV6); err != nil {
		t.Fatal(err)
	}
	builtV6 := mustBuildTun(t, &tunConfV6)
	if builtV6.AutoOutboundsInterface != "" {
		t.Fatalf("dual-stack AutoOutboundsInterface = %q, want empty", builtV6.AutoOutboundsInterface)
	}
	if builtV6.MTU != 1400 {
		t.Fatalf("explicit MTU 1400 was altered to %d", builtV6.MTU)
	}
	if !slices.Equal(builtV6.AutoSystemRoutingTable, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("dual-stack routing table = %v", builtV6.AutoSystemRoutingTable)
	}
	if got := rootV6["dns"].(map[string]any)["queryStrategy"]; got != "UseIP" {
		t.Fatalf("dual-stack DNS queryStrategy = %v, want UseIP", got)
	}
}

func mustBuildTun(t *testing.T, tc *conf.TunConfig) *tun.Config {
	t.Helper()
	msg, err := tc.Build()
	if err != nil {
		t.Fatal(err)
	}
	return msg.(*tun.Config)
}
