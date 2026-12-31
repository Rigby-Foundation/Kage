package core

import (
	"net/netip"
	"sort"
	"strings"
)

// Windows interface type constants from ipifcons.h, kept platform-neutral so
// route selection logic is unit-tested on every OS.
const (
	winIfTypeSoftwareLoopback = 24
	winIfTypePropVirtual      = 53
	winIfTypeTunnel           = 131
	// winMaxDirectMTU caps Windows Wintun MTU so UDP/QUIC packets going direct
	// over standard 1500-byte Ethernet/Wi-Fi links are not dropped with
	// WSAEMSGSIZE when the default 9000 MTU is left in settings.
	winMaxDirectMTU = 1500
)

var winCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

type windowsRouteCandidate struct {
	Prefix      netip.Prefix
	IfaceIndex  uint32
	IfaceLUID   uint64
	IfaceName   string
	IfaceDesc   string
	IfType      uint32
	OperUp      bool
	TotalMetric uint32
	// HasGateway is true when the route's NextHop is a real gateway rather than
	// an on-link unspecified address (0.0.0.0 / ::), which distinguishes routed
	// physical interfaces from on-link tunnel adapters.
	HasGateway bool
	// HasUsableV4 / HasGlobalV6 report whether the interface holds a routable
	// address of that family (not just link-local fe80:: or ULA fd::).
	HasUsableV4 bool
	HasGlobalV6 bool
}

type windowsSpecificRoute struct {
	Prefix     netip.Prefix
	IfaceIndex uint32
	Metric     uint32
}

type windowsOutboundPlan struct {
	DefaultV4     uint32
	DefaultV4LUID uint64
	DefaultV4Name string
	DefaultV6     uint32
	DefaultV6LUID uint64
	DefaultV6Name string
	Specific      []windowsSpecificRoute
}

func isKageTUNAdapter(name, tunName string) bool {
	if tunName == "" {
		return false
	}
	lowerName := strings.ToLower(strings.TrimSpace(name))
	lowerTUN := strings.ToLower(strings.TrimSpace(tunName))
	return lowerName == lowerTUN || strings.HasPrefix(lowerName, lowerTUN+" ")
}

func isVirtualOrTunnelAdapter(ifType uint32, name, desc string) bool {
	if ifType == winIfTypeTunnel || ifType == winIfTypePropVirtual || ifType == winIfTypeSoftwareLoopback {
		return true
	}
	combined := strings.ToLower(name + " " + desc)
	for _, marker := range []string{
		"tailscale", "wireguard", "wintun", "zerotier", "openvpn",
		"tap-windows", "hyper-v", "vethernet", "wsl", "vmware",
		"virtualbox", "nordlynx", "mullvad", "cloudflare", "warp",
		"amnezia", "sing-box", "clash", "mihomo", "nuggetvpn", "kage",
		"teredo", "isatap", "6to4",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func isPrivateOrCGNAT(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() || (addr.Is4() && winCGNATPrefix.Contains(addr))
}

// selectWindowsOutbound picks the best outbound interface independently for
// IPv4 and IPv6 by lowest effective route metric, avoiding Xray's built-in
// Windows auto-picker issues (blind Wi-Fi preference over Ethernet, colliding
// with Tailscale/virtual adapters, picking link-local-only IPv6 routes, and
// clearing to nil on transient route blips).
func selectWindowsOutbound(
	routes []windowsRouteCandidate,
	tunName string,
	prev windowsOutboundPlan,
	upInterfaces map[uint32]bool,
) windowsOutboundPlan {
	var (
		bestPhysV4, bestAnyV4 *windowsRouteCandidate
		bestPhysV6, bestAnyV6 *windowsRouteCandidate
		specific              []windowsSpecificRoute
	)

	better := func(cur, cand *windowsRouteCandidate) bool {
		if cur == nil {
			return true
		}
		if cand.HasGateway != cur.HasGateway {
			return cand.HasGateway
		}
		return cand.TotalMetric < cur.TotalMetric
	}

	for i := range routes {
		r := &routes[i]
		if !r.OperUp || r.IfaceIndex == 0 || r.IfType == winIfTypeSoftwareLoopback {
			continue
		}
		if isKageTUNAdapter(r.IfaceName, tunName) {
			continue
		}
		if !r.Prefix.IsValid() {
			continue
		}
		addr := r.Prefix.Addr().Unmap()
		bits := r.Prefix.Bits()
		virtual := isVirtualOrTunnelAdapter(r.IfType, r.IfaceName, r.IfaceDesc)

		if bits == 0 {
			if addr.Is4() {
				if !r.HasUsableV4 {
					continue
				}
				if !virtual && better(bestPhysV4, r) {
					bestPhysV4 = r
				}
				if better(bestAnyV4, r) {
					bestAnyV4 = r
				}
			} else {
				if !r.HasGlobalV6 {
					continue
				}
				if !virtual && better(bestPhysV6, r) {
					bestPhysV6 = r
				}
				if better(bestAnyV6, r) {
					bestAnyV6 = r
				}
			}
			continue
		}

		// Keep non-TUN specific subnets (e.g. Tailscale 100.64.0.0/10,
		// MagicDNS /32, LAN /24) so direct dials to peers on secondary
		// adapters leave through that adapter instead of the default NIC.
		// Never allow broad prefixes (like /1 split-defaults or 2000::/3) or
		// virtual-adapter public routes to hijack public website traffic.
		if addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		if virtual {
			if bits < 7 || !isPrivateOrCGNAT(addr) {
				continue
			}
		} else if bits < 8 {
			continue
		}
		specific = append(specific, windowsSpecificRoute{
			Prefix:     netip.PrefixFrom(addr, bits).Masked(),
			IfaceIndex: r.IfaceIndex,
			Metric:     r.TotalMetric,
		})
	}

	sort.SliceStable(specific, func(i, j int) bool {
		if specific[i].Prefix.Bits() != specific[j].Prefix.Bits() {
			return specific[i].Prefix.Bits() > specific[j].Prefix.Bits()
		}
		return specific[i].Metric < specific[j].Metric
	})

	plan := windowsOutboundPlan{Specific: specific}
	chosenV4 := bestPhysV4
	if chosenV4 == nil {
		chosenV4 = bestAnyV4
	}
	if chosenV4 != nil {
		plan.DefaultV4 = chosenV4.IfaceIndex
		plan.DefaultV4LUID = chosenV4.IfaceLUID
		plan.DefaultV4Name = chosenV4.IfaceName
	} else if prev.DefaultV4 != 0 && upInterfaces[prev.DefaultV4] {
		plan.DefaultV4 = prev.DefaultV4
		plan.DefaultV4LUID = prev.DefaultV4LUID
		plan.DefaultV4Name = prev.DefaultV4Name
	}

	chosenV6 := bestPhysV6
	if chosenV6 == nil {
		chosenV6 = bestAnyV6
	}
	if chosenV6 != nil {
		plan.DefaultV6 = chosenV6.IfaceIndex
		plan.DefaultV6LUID = chosenV6.IfaceLUID
		plan.DefaultV6Name = chosenV6.IfaceName
	} else if prev.DefaultV6 != 0 && upInterfaces[prev.DefaultV6] {
		plan.DefaultV6 = prev.DefaultV6
		plan.DefaultV6LUID = prev.DefaultV6LUID
		plan.DefaultV6Name = prev.DefaultV6Name
	}
	return plan
}

// interfaceFor returns the Windows interface index that outbound traffic to
// addr should bind to, or 0 for loopback / no available route.
func (p windowsOutboundPlan) interfaceFor(addr netip.Addr) uint32 {
	if !addr.IsValid() {
		return 0
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return 0
	}
	for _, route := range p.Specific {
		if route.Prefix.Addr().Is4() == addr.Is4() && route.Prefix.Contains(addr) {
			return route.IfaceIndex
		}
	}
	if addr.Is4() {
		return p.DefaultV4
	}
	return p.DefaultV6
}

// applyWindowsTUNConfig rewrites the desktop TUN inbound (and DNS query
// strategy) for Windows:
//   - Explicitly sets autoOutboundsInterface="" (not omitted, because Xray's
//     conf.TunConfig.Build treats a nil/absent field as "auto"!).
//   - Caps Wintun MTU to 1500 so direct UDP/QUIC packets don't exceed physical
//     NIC MTU and trigger WSAEMSGSIZE.
//   - When the host has no global IPv6 outbound interface, removes IPv6 from
//     the TUN gateway/routes and switches DNS to UseIPv4 so browsers don't
//     dial IPv6 into direct-routed websites and fail with ERR_CONNECTION_CLOSED.
func applyWindowsTUNConfig(root map[string]any, hasV6 bool) (tunName string, route4, route6, found bool) {
	inbounds, _ := root["inbounds"].([]any)
	for _, entry := range inbounds {
		inbound, _ := entry.(map[string]any)
		if inbound["protocol"] != "tun" {
			continue
		}
		settings, _ := inbound["settings"].(map[string]any)
		if settings == nil {
			continue
		}
		rawRoutes, desktop := settings["autoSystemRoutingTable"]
		if !desktop {
			continue
		}
		found = true
		if name, ok := settings["name"].(string); ok && strings.TrimSpace(name) != "" {
			tunName = name
		}

		// Must be explicit empty string (not deleted): Xray's TunConfig.Build
		// defaults a nil/missing autoOutboundsInterface back to "auto".
		settings["autoOutboundsInterface"] = ""

		if mtu := numericMTU(settings["MTU"]); mtu > winMaxDirectMTU {
			settings["MTU"] = winMaxDirectMTU
		} else if mtu := numericMTU(settings["mtu"]); mtu > winMaxDirectMTU {
			settings["mtu"] = winMaxDirectMTU
		}

		if list, ok := rawRoutes.([]any); ok {
			filtered := make([]any, 0, len(list))
			for _, item := range list {
				cidr, ok := item.(string)
				if !ok {
					continue
				}
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					filtered = append(filtered, cidr)
					continue
				}
				if prefix.Addr().Is4() {
					route4 = true
					filtered = append(filtered, cidr)
				} else if hasV6 {
					route6 = true
					filtered = append(filtered, cidr)
				}
			}
			settings["autoSystemRoutingTable"] = filtered
		}

		if !hasV6 {
			if gateways, ok := settings["gateway"].([]any); ok {
				v4Only := make([]any, 0, len(gateways))
				for _, item := range gateways {
					cidr, ok := item.(string)
					if !ok {
						continue
					}
					if prefix, err := netip.ParsePrefix(cidr); err != nil || prefix.Addr().Is4() {
						v4Only = append(v4Only, cidr)
					}
				}
				if len(v4Only) > 0 {
					settings["gateway"] = v4Only
				}
			}
		}
	}

	if found && !hasV6 {
		if dns, ok := root["dns"].(map[string]any); ok {
			if strategy, _ := dns["queryStrategy"].(string); strategy == "" || strategy == "UseIP" {
				dns["queryStrategy"] = "UseIPv4"
			}
		}
	}
	return tunName, route4, route6, found
}

func numericMTU(value any) uint32 {
	switch n := value.(type) {
	case float64:
		if n > 0 {
			return uint32(n)
		}
	case int:
		if n > 0 {
			return uint32(n)
		}
	case uint32:
		return n
	}
	return 0
}
