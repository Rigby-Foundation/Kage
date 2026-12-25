package core

import (
	"net/netip"
	"testing"
)

func TestSelectWindowsOutboundPrefersBestMetricNotWifi(t *testing.T) {
	routes := []windowsRouteCandidate{
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 10, IfaceLUID: 100,
			IfaceName: "NuggetVPN", IfaceDesc: "Wintun Userspace Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 0,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 12, IfaceLUID: 120,
			IfaceName: "Ethernet", IfaceDesc: "Realtek PCIe GbE Family Controller", IfType: 6,
			OperUp: true, TotalMetric: 25,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 15, IfaceLUID: 150,
			IfaceName: "Wi-Fi", IfaceDesc: "Intel Wi-Fi 6E AX211", IfType: 71,
			OperUp: true, TotalMetric: 55,
		},
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/0"), IfaceIndex: 20, IfaceLUID: 200,
			IfaceName: "Tailscale", IfaceDesc: "Tailscale Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 5,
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
			OperUp: true, TotalMetric: 25,
		},
		{
			Prefix: netip.MustParsePrefix("::/0"), IfaceIndex: 15, IfaceLUID: 150,
			IfaceName: "Wi-Fi", IfaceDesc: "Intel Wi-Fi", IfType: 71,
			OperUp: true, TotalMetric: 40,
		},
		// Tailscale specific routes must route Tailscale peers and MagicDNS to Tailscale.
		{
			Prefix: netip.MustParsePrefix("100.64.0.0/10"), IfaceIndex: 20, IfaceLUID: 200,
			IfaceName: "Tailscale", IfaceDesc: "Tailscale Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 5,
		},
		{
			Prefix: netip.MustParsePrefix("fd7a:115c:a1e0::/48"), IfaceIndex: 20, IfaceLUID: 200,
			IfaceName: "Tailscale", IfaceDesc: "Tailscale Tunnel", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 5,
		},
		// Split-default /1 from another VPN must not hijack general internet dials.
		{
			Prefix: netip.MustParsePrefix("0.0.0.0/1"), IfaceIndex: 25, IfaceLUID: 250,
			IfaceName: "OtherVPN", IfaceDesc: "OpenVPN TAP", IfType: winIfTypePropVirtual,
			OperUp: true, TotalMetric: 1,
		},
	}

	up := map[uint32]bool{12: true, 15: true, 20: true, 25: true}
	plan := selectWindowsOutbound(routes, "NuggetVPN", windowsOutboundPlan{}, up)

	if plan.DefaultV4 != 12 || plan.DefaultV6 != 15 {
		t.Fatalf("got defaults v4=%d v6=%d, want 12 and 15", plan.DefaultV4, plan.DefaultV6)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("1.1.1.1")); got != 12 {
		t.Fatalf("public IPv4 => %d, want 12 (not split-default /1)", got)
	}
	if got := plan.interfaceFor(netip.MustParseAddr("2606:4700::1111")); got != 15 {
		t.Fatalf("public IPv6 => %d, want 15", got)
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
