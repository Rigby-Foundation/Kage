//go:build windows

package core

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	winIPUnicastIf   = 31
	winIPv6UnicastIf = 31
)

var (
	registerWinControllerOnce sync.Once
	activeWinOutbound         atomic.Pointer[windowsOutboundManager]
)

// preparePlatform replaces Xray's built-in Windows autoOutboundsInterface with
// Kage's own metric-aware, dual-family, leak-free dialer controller.
func preparePlatform(config []byte, sink LogSink) ([]byte, func(), error) {
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, nil, err
	}

	// Probe whether this config has a desktop TUN and determine its name first.
	tunName, hasDesktopTUN := detectWindowsTUNName(root)
	if !hasDesktopTUN {
		return config, func() {}, nil
	}

	// Inspect the host's active IPv4/IPv6 interfaces before shaping the TUN
	// config so IPv6 is only advertised on Wintun when the host actually has a
	// global IPv6 route.
	initial := snapshotWindowsOutbound(tunName, windowsOutboundPlan{})
	_, route4, route6, _ := applyWindowsTUNConfig(root, initial.DefaultV6 != 0)

	var families []winipcfg.AddressFamily
	if route4 {
		families = append(families, windows.AF_INET)
	}
	if route6 {
		families = append(families, windows.AF_INET6)
	}

	manager, err := newWindowsOutboundManager(tunName, families, initial, sink)
	if err != nil {
		return nil, nil, err
	}
	data, err := json.Marshal(root)
	if err != nil {
		manager.close()
		return nil, nil, err
	}
	return data, manager.close, nil
}

func detectWindowsTUNName(root map[string]any) (string, bool) {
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
		if _, desktop := settings["autoSystemRoutingTable"]; !desktop {
			continue
		}
		if name, ok := settings["name"].(string); ok && strings.TrimSpace(name) != "" {
			return name, true
		}
		return tunAdapterName, true
	}
	return "", false
}

type weakHostKey struct {
	luid   winipcfg.LUID
	family winipcfg.AddressFamily
}

type windowsOutboundManager struct {
	tunName  string
	families []winipcfg.AddressFamily
	sink     LogSink

	mu          sync.RWMutex
	plan        windowsOutboundPlan
	turnedOff   map[weakHostKey]bool
	warnedFwd   map[weakHostKey]bool
	closed      bool
	routeChange *winipcfg.RouteChangeCallback
	ifaceChange *winipcfg.InterfaceChangeCallback
}

func newWindowsOutboundManager(
	tunName string,
	families []winipcfg.AddressFamily,
	initial windowsOutboundPlan,
	sink LogSink,
) (*windowsOutboundManager, error) {
	m := &windowsOutboundManager{
		tunName:   tunName,
		families:  families,
		sink:      sink,
		plan:      initial,
		turnedOff: map[weakHostKey]bool{},
		warnedFwd: map[weakHostKey]bool{},
	}
	m.mu.Lock()
	m.syncWeakHostLocked(initial)
	m.mu.Unlock()
	m.logPlan("Windows outbound", initial)

	registerWinControllerOnce.Do(func() {
		_ = internet.RegisterDialerController(func(network, address string, c syscall.RawConn) error {
			current := activeWinOutbound.Load()
			if current == nil {
				return nil
			}
			return current.control(network, address, c)
		})
	})
	activeWinOutbound.Store(m)

	if cbr, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) {
		m.refresh()
	}); err == nil {
		m.routeChange = cbr
	}
	if cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) {
		m.refresh()
	}); err == nil {
		m.ifaceChange = cbi
	}
	return m, nil
}

func (m *windowsOutboundManager) log(level, message string) {
	if m.sink != nil {
		m.sink(level, message)
	}
}

func (m *windowsOutboundManager) logPlan(prefix string, plan windowsOutboundPlan) {
	v4 := "none"
	if plan.DefaultV4 != 0 {
		v4 = fmt.Sprintf("%s (#%d)", plan.DefaultV4Name, plan.DefaultV4)
	}
	v6 := "none (IPv4-only TUN)"
	if plan.DefaultV6 != 0 {
		v6 = fmt.Sprintf("%s (#%d)", plan.DefaultV6Name, plan.DefaultV6)
	}
	m.log("info", fmt.Sprintf("[tun] %s: IPv4=%s, IPv6=%s", prefix, v4, v6))
}

func (m *windowsOutboundManager) close() {
	activeWinOutbound.CompareAndSwap(m, nil)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	cbr, cbi := m.routeChange, m.ifaceChange
	m.routeChange, m.ifaceChange = nil, nil
	m.restoreWeakHostLocked(nil)
	m.mu.Unlock()

	if cbr != nil {
		_ = cbr.Unregister()
	}
	if cbi != nil {
		_ = cbi.Unregister()
	}
}

func (m *windowsOutboundManager) refresh() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	prev := m.plan
	m.mu.Unlock()

	next := snapshotWindowsOutbound(m.tunName, prev)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	changed := next.DefaultV4 != prev.DefaultV4 || next.DefaultV6 != prev.DefaultV6
	m.plan = next
	m.syncWeakHostLocked(next)
	m.mu.Unlock()

	if changed {
		m.logPlan("Windows outbound updated", next)
	}
}

func snapshotWindowsOutbound(tunName string, prev windowsOutboundPlan) windowsOutboundPlan {
	table, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return prev
	}

	usableV4 := map[winipcfg.LUID]bool{}
	globalV6 := map[winipcfg.LUID]bool{}
	hasAddrTable := false
	if addrs, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC); err == nil {
		hasAddrTable = true
		for i := range addrs {
			row := &addrs[i]
			if row.SkipAsSource || (row.DadState != winipcfg.DadStatePreferred && row.DadState != winipcfg.DadStateDeprecated) {
				continue
			}
			addr := row.Address.Addr().Unmap()
			if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
				continue
			}
			if addr.Is4() {
				usableV4[row.InterfaceLUID] = true
			} else if addr.IsGlobalUnicast() && !addr.IsPrivate() {
				globalV6[row.InterfaceLUID] = true
			}
		}
	}

	type cachedIface struct {
		name    string
		desc    string
		ifType  uint32
		operUp  bool
		metric4 uint32
		has4    bool
		metric6 uint32
		has6    bool
	}
	ifCache := map[winipcfg.LUID]*cachedIface{}
	upIndices := map[uint32]bool{}
	candidates := make([]windowsRouteCandidate, 0, len(table))

	for i := range table {
		row := &table[i]
		info, ok := ifCache[row.InterfaceLUID]
		if !ok {
			info = &cachedIface{}
			if ifrow, err := row.InterfaceLUID.Interface(); err == nil {
				info.name = ifrow.Alias()
				info.desc = ifrow.Description()
				info.ifType = uint32(ifrow.Type)
				info.operUp = ifrow.OperStatus == winipcfg.IfOperStatusUp
				if info.operUp {
					upIndices[ifrow.InterfaceIndex] = true
				}
			}
			if ip4, err := row.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
				info.metric4, info.has4 = ip4.Metric, true
			}
			if ip6, err := row.InterfaceLUID.IPInterface(windows.AF_INET6); err == nil {
				info.metric6, info.has6 = ip6.Metric, true
			}
			ifCache[row.InterfaceLUID] = info
		}
		if !info.operUp {
			continue
		}
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() {
			continue
		}
		ifaceMetric := uint32(0)
		if prefix.Addr().Unmap().Is4() {
			if !info.has4 {
				continue
			}
			ifaceMetric = info.metric4
		} else {
			if !info.has6 {
				continue
			}
			ifaceMetric = info.metric6
		}
		nextHop := row.NextHop.Addr().Unmap()
		hasGateway := nextHop.IsValid() && !nextHop.IsUnspecified()

		hasV4 := info.has4
		hasV6 := info.has6
		if hasAddrTable {
			hasV4 = usableV4[row.InterfaceLUID]
			hasV6 = globalV6[row.InterfaceLUID]
		}
		candidates = append(candidates, windowsRouteCandidate{
			Prefix:      prefix,
			IfaceIndex:  row.InterfaceIndex,
			IfaceLUID:   uint64(row.InterfaceLUID),
			IfaceName:   info.name,
			IfaceDesc:   info.desc,
			IfType:      info.ifType,
			OperUp:      info.operUp,
			TotalMetric: row.Metric + ifaceMetric,
			HasGateway:  hasGateway,
			HasUsableV4: hasV4,
			HasGlobalV6: hasV6,
		})
	}

	return selectWindowsOutbound(candidates, tunName, prev, upIndices)
}

func (m *windowsOutboundManager) syncWeakHostLocked(plan windowsOutboundPlan) {
	desired := map[weakHostKey]string{}
	for _, family := range m.families {
		var luid winipcfg.LUID
		var name string
		if family == windows.AF_INET {
			luid, name = winipcfg.LUID(plan.DefaultV4LUID), plan.DefaultV4Name
		} else {
			luid, name = winipcfg.LUID(plan.DefaultV6LUID), plan.DefaultV6Name
		}
		if luid != 0 {
			desired[weakHostKey{luid: luid, family: family}] = name
		}
	}
	m.restoreWeakHostLocked(desired)
	for key, name := range desired {
		row, err := key.luid.IPInterface(key.family)
		if err != nil {
			continue
		}
		if row.ForwardingEnabled && !m.warnedFwd[key] {
			m.warnedFwd[key] = true
			m.log("warn", fmt.Sprintf("[tun] IP forwarding is enabled on %s (Mobile Hotspot / ICS); Windows may route direct connections back into TUN", name))
		}
		if m.turnedOff[key] || !row.WeakHostSend {
			continue
		}
		row.WeakHostSend = false
		if row.Family == windows.AF_INET {
			row.SitePrefixLength = 0
		}
		if err := row.Set(); err == nil {
			m.turnedOff[key] = true
		} else {
			m.log("warn", fmt.Sprintf("[tun] unable to turn weak host send off on %s: %v", name, err))
		}
	}
}

func (m *windowsOutboundManager) restoreWeakHostLocked(keep map[weakHostKey]string) {
	for key := range m.turnedOff {
		if keep != nil {
			if _, ok := keep[key]; ok {
				continue
			}
		}
		if row, err := key.luid.IPInterface(key.family); err == nil {
			row.WeakHostSend = true
			if row.Family == windows.AF_INET {
				row.SitePrefixLength = 0
			}
			_ = row.Set()
		}
		delete(m.turnedOff, key)
	}
}

func (m *windowsOutboundManager) control(network, address string, c syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil
	}
	dest := addrPort.Addr().Unmap()
	if dest.IsLoopback() || dest.IsUnspecified() {
		return nil
	}

	m.mu.RLock()
	plan := m.plan
	m.mu.RUnlock()

	v4Index := plan.DefaultV4
	v6Index := plan.DefaultV6
	targetIndex := plan.interfaceFor(dest)
	if dest.Is4() && targetIndex != 0 {
		v4Index = targetIndex
	} else if dest.Is6() && targetIndex != 0 {
		v6Index = targetIndex
	}

	var sockErr error
	controlErr := c.Control(func(fd uintptr) {
		sockErr = bindWindowsSocket(network, fd, dest.Is6(), v4Index, v6Index)
	})
	if sockErr != nil {
		return sockErr
	}
	return controlErr
}

func bindWindowsSocket(network string, fd uintptr, destIs6 bool, v4Index, v6Index uint32) error {
	if destIs6 && v6Index == 0 {
		return internet.NewBindError(errors.New("no IPv6 outbound interface"))
	}
	if !destIs6 && v4Index == 0 {
		return internet.NewBindError(errors.New("no IPv4 outbound interface"))
	}

	handle := windows.Handle(fd)
	switch network {
	case "tcp4", "udp4", "ip4":
		if v4Index == 0 {
			return internet.NewBindError(errors.New("no IPv4 outbound interface"))
		}
		return bindWindowsIPv4(handle, network == "udp4", v4Index)

	case "tcp6", "udp6", "ip6":
		dualStack := false
		if network == "udp6" {
			v6Only, err := windows.GetsockoptInt(handle, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
			if err != nil {
				return internet.NewBindError(err)
			}
			dualStack = v6Only == 0
		}
		var err6, err4 error
		if v6Index != 0 {
			err6 = bindWindowsIPv6(handle, network == "udp6", v6Index)
		} else if !dualStack {
			return internet.NewBindError(errors.New("no IPv6 outbound interface"))
		}
		if dualStack {
			if v4Index != 0 {
				err4 = bindWindowsIPv4(handle, true, v4Index)
			}
			// If either family failed on a dual-stack UDP socket, return BindError
			// so Xray's system_dialer retries with a single-family udp4/udp6 socket.
			if err6 != nil {
				return err6
			}
			if err4 != nil {
				return err4
			}
			return nil
		}
		return err6
	}
	return nil
}

func bindWindowsIPv4(handle windows.Handle, isUDP bool, ifaceIndex uint32) error {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], ifaceIndex)
	val := int(*(*int32)(unsafe.Pointer(&raw[0])))
	if err := windows.SetsockoptInt(handle, windows.IPPROTO_IP, winIPUnicastIf, val); err != nil {
		return internet.NewBindError(err)
	}
	if isUDP {
		if err := windows.SetsockoptInt(handle, windows.IPPROTO_IP, windows.IP_MULTICAST_IF, val); err != nil {
			return internet.NewBindError(err)
		}
	}
	return nil
}

func bindWindowsIPv6(handle windows.Handle, isUDP bool, ifaceIndex uint32) error {
	if err := windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, winIPv6UnicastIf, int(ifaceIndex)); err != nil {
		return internet.NewBindError(err)
	}
	if isUDP {
		if err := windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, windows.IPV6_MULTICAST_IF, int(ifaceIndex)); err != nil {
			return internet.NewBindError(err)
		}
	}
	return nil
}
