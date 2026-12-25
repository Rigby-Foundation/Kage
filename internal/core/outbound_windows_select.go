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
)

type windowsRouteCandidate struct {
	Prefix      netip.Prefix
	IfaceIndex  uint32
	IfaceLUID   uint64
	IfaceName   string
	IfaceDesc   string
	IfType      uint32
	OperUp      bool
	TotalMetric uint32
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
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

// selectWindowsOutbound picks the best outbound interface independently for
// IPv4 and IPv6 by lowest effective route metric, avoiding Xray's built-in
// Windows auto-picker issues (blind Wi-Fi preference over Ethernet, colliding
// with Tailscale/virtual adapters, mixing IPv4/IPv6 routes, and clearing to
// nil on transient route blips).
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
		return cand.TotalMetric < cur.TotalMetric
	}

	for i := range routes {
		r := &routes[i]
		if !r.OperUp || r.IfaceIndex == 0 || r.IfType == winIfTypeSoftwareLoopback {
			continue
		}
		if tunName != "" && strings.EqualFold(r.IfaceName, tunName) {
			continue
		}
		if !r.Prefix.IsValid() {
			continue
		}
		addr := r.Prefix.Addr().Unmap()
		bits := r.Prefix.Bits()

		if bits == 0 {
			virtual := isVirtualOrTunnelAdapter(r.IfType, r.IfaceName, r.IfaceDesc)
			if addr.Is4() {
				if !virtual && better(bestPhysV4, r) {
					bestPhysV4 = r
				}
				if better(bestAnyV4, r) {
					bestAnyV4 = r
				}
			} else {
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
		// Ignore split-default /1 routes (0.0.0.0/1, 128.0.0.0/1) from
		// other VPNs as well as loopback/multicast prefixes.
		if bits <= 1 || addr.IsLoopback() || addr.IsMulticast() {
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
