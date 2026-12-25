//go:build windows

package core

import (
	"encoding/binary"
	"encoding/json"
	"errors"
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
func preparePlatform(config []byte) ([]byte, func(), error) {
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, nil, err
	}
	inbounds, _ := root["inbounds"].([]any)
	tunName := tunAdapterName
	var route4, route6 bool
	foundDesktopTUN := false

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
		foundDesktopTUN = true
		if name, ok := settings["name"].(string); ok && strings.TrimSpace(name) != "" {
			tunName = name
		}
		if list, ok := rawRoutes.([]any); ok {
			for _, item := range list {
				if cidr, ok := item.(string); ok {
					if prefix, err := netip.ParsePrefix(cidr); err == nil {
						if prefix.Addr().Is4() {
							route4 = true
						} else {
							route6 = true
						}
					}
				}
			}
		}
		// Hand outbound socket binding to our controller so Xray's TUN does not
		// register its leaking controller or mis-select Wi-Fi / virtual NICs.
		delete(settings, "autoOutboundsInterface")
	}
	if !foundDesktopTUN {
		return config, func() {}, nil
	}

	var families []winipcfg.AddressFamily
	if route4 {
		families = append(families, windows.AF_INET)
	}
	if route6 {
		families = append(families, windows.AF_INET6)
	}

	manager, err := newWindowsOutboundManager(tunName, families)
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

type weakHostKey struct {
	luid   winipcfg.LUID
	family winipcfg.AddressFamily
}

type windowsOutboundManager struct {
	tunName  string
	families []winipcfg.AddressFamily

	mu          sync.RWMutex
	plan        windowsOutboundPlan
	turnedOff   map[weakHostKey]bool
	closed      bool
	routeChange *winipcfg.RouteChangeCallback
	ifaceChange *winipcfg.InterfaceChangeCallback
}

func newWindowsOutboundManager(tunName string, families []winipcfg.AddressFamily) (*windowsOutboundManager, error) {
	m := &windowsOutboundManager{
		tunName:   tunName,
		families:  families,
		turnedOff: map[weakHostKey]bool{},
	}
	m.refresh()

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

	table, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return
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
		candidates = append(candidates, windowsRouteCandidate{
			Prefix:      prefix,
			IfaceIndex:  row.InterfaceIndex,
			IfaceLUID:   uint64(row.InterfaceLUID),
			IfaceName:   info.name,
			IfaceDesc:   info.desc,
			IfType:      info.ifType,
			OperUp:      info.operUp,
			TotalMetric: row.Metric + ifaceMetric,
		})
	}

	next := selectWindowsOutbound(candidates, m.tunName, prev, upIndices)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.plan = next
	m.syncWeakHostLocked(next)
}

func (m *windowsOutboundManager) syncWeakHostLocked(plan windowsOutboundPlan) {
	desired := map[weakHostKey]bool{}
	for _, family := range m.families {
		var luid winipcfg.LUID
		if family == windows.AF_INET {
			luid = winipcfg.LUID(plan.DefaultV4LUID)
		} else {
			luid = winipcfg.LUID(plan.DefaultV6LUID)
		}
		if luid != 0 {
			desired[weakHostKey{luid: luid, family: family}] = true
		}
	}
	m.restoreWeakHostLocked(desired)
	for key := range desired {
		if m.turnedOff[key] {
			continue
		}
		row, err := key.luid.IPInterface(key.family)
		if err != nil || !row.WeakHostSend {
			continue
		}
		row.WeakHostSend = false
		if row.Family == windows.AF_INET {
			row.SitePrefixLength = 0
		}
		if err := row.Set(); err == nil {
			m.turnedOff[key] = true
		}
	}
}

func (m *windowsOutboundManager) restoreWeakHostLocked(keep map[weakHostKey]bool) {
	for key := range m.turnedOff {
		if keep != nil && keep[key] {
			continue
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
