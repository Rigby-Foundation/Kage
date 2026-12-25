// Package xrayruntime owns a native Xray instance and its in-process traffic
// tracking. It has no HTTP controller and no dependency on another core.
package xrayruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	rsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

type LogSink func(level, message string)

type ConnectionInfo struct {
	ID          string `json:"id"`
	Network     string `json:"network"`
	Protocol    string `json:"protocol,omitempty"`
	Host        string `json:"host,omitempty"`
	Destination string `json:"destination"`
	Process     string `json:"process,omitempty"`
	Rule        int    `json:"rule"`
	Outbound    string `json:"outbound"`
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	Started     int64  `json:"started"`
}

const (
	ruleUnresolved = -2
	// procCacheTTL caches UDP socket-owner lookups briefly so repeated flows
	// from the same bound UDP port (e.g. BitTorrent/Tailscale) do not re-scan
	// the OS socket table on every packet flow.
	procCacheTTL = 2 * time.Second
	procCacheMax = 512
	// maxConcurrentProcLookups bounds simultaneous OS socket-table scans so a
	// connection burst never stalls outbound dials.
	maxConcurrentProcLookups = 4
)

type procCacheKey struct {
	network string
	srcIP   string
	srcPort uint16
}

type procCacheEntry struct {
	process string
	expires time.Time
}

type connection struct {
	info       ConnectionInfo
	rule       atomic.Int32
	routingCtx *rsession.Context
	up, down   atomic.Int64
	close      func()
}

func (c *connection) resolveRule(router routing.Router) int {
	if existing := int(c.rule.Load()); existing != ruleUnresolved {
		return existing
	}
	resolved := -1
	if router != nil && c.routingCtx != nil {
		if route, err := router.PickRoute(c.routingCtx); err == nil {
			if rule, err := strconv.Atoi(route.GetRuleTag()); err == nil {
				resolved = rule
			}
		}
	}
	c.rule.Store(int32(resolved))
	return resolved
}

type tracker struct {
	mu       sync.Mutex
	open     map[string]*connection
	up, down atomic.Int64
	rules    int
	router   routing.Router
	usageID  string
	byRoute  map[string]*trafficCounter
	byApp    map[string]*trafficCounter

	procMu    sync.Mutex
	procCache map[procCacheKey]procCacheEntry
	procSem   chan struct{}
}

func (t *tracker) lookupProcess(network, srcIP string, srcPort uint16, targetIP string, targetPort uint16) string {
	if network != "tcp" && network != "udp" {
		return ""
	}
	key := procCacheKey{network: network, srcIP: srcIP, srcPort: srcPort}
	if network == "udp" {
		now := time.Now()
		t.procMu.Lock()
		if entry, ok := t.procCache[key]; ok && now.Before(entry.expires) {
			t.procMu.Unlock()
			return entry.process
		}
		t.procMu.Unlock()
	}
	select {
	case t.procSem <- struct{}{}:
		defer func() { <-t.procSem }()
	default:
		return ""
	}
	_, name, path, err := xnet.FindProcess(network, srcIP, srcPort, targetIP, targetPort)
	if err != nil {
		return ""
	}
	process := path
	if process == "" {
		process = name
	}
	if network == "udp" && process != "" {
		now := time.Now()
		t.procMu.Lock()
		if len(t.procCache) >= procCacheMax {
			for k, v := range t.procCache {
				if now.After(v.expires) {
					delete(t.procCache, k)
				}
			}
			if len(t.procCache) >= procCacheMax {
				clear(t.procCache)
			}
		}
		t.procCache[key] = procCacheEntry{process: process, expires: now.Add(procCacheTTL)}
		t.procMu.Unlock()
	}
	return process
}

type Instance struct {
	mu                sync.Mutex
	instance          *xcore.Instance
	tracker           *tracker
	scriptDir         string
	savedControllers  int
	restoreController bool
}

func (i *Instance) Running() bool { i.mu.Lock(); defer i.mu.Unlock(); return i.instance != nil }

// StartConfig stops the previous instance and starts Xray from native JSON.
// Generated routing code is written to a private, short-lived file because
// Xray's Lua router accepts file paths, not inline programs.
func (i *Instance) StartConfig(config []byte, script string, ruleCount int, assetDir string, sink LogSink) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.stopLocked(); err != nil {
		return err
	}
	if assetDir != "" {
		_ = os.Setenv("XRAY_LOCATION_ASSET", assetDir)
	}
	if script != "" {
		var root map[string]any
		if err := json.Unmarshal(config, &root); err != nil {
			return err
		}
		dir, err := os.MkdirTemp("", "kage-routing-")
		if err != nil {
			return err
		}
		i.scriptDir = dir
		path := filepath.Join(dir, "routing.lua")
		if err = os.WriteFile(path, []byte(script), 0o600); err != nil {
			i.clearScript()
			return err
		}
		routing, _ := root["routing"].(map[string]any)
		if routing == nil {
			routing = map[string]any{}
		}
		delete(routing, "rules")
		delete(routing, "domainStrategy")
		routing["script"] = path
		root["routing"] = routing
		config, err = json.Marshal(root)
		if err != nil {
			i.clearScript()
			return err
		}
	}
	instance, err := startXray(config, sink)
	if err != nil {
		i.clearScript()
		return err
	}
	t := &tracker{
		open: map[string]*connection{}, rules: ruleCount, usageID: uuid.NewString(),
		byRoute: map[string]*trafficCounter{}, byApp: map[string]*trafficCounter{},
		procCache: map[procCacheKey]procCacheEntry{},
		procSem:   make(chan struct{}, maxConcurrentProcLookups),
	}
	if r := instance.GetFeature(routing.RouterType()); r != nil {
		t.router = r.(routing.Router)
	}
	manager := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handlers := manager.ListHandlers(context.Background())
	first := manager.GetDefaultHandler()
	// Keep the original default first. RemoveHandler only detaches it; the
	// wrapper owns its lifecycle from this point onward.
	sort.SliceStable(handlers, func(a, b int) bool { return handlers[a] == first && handlers[b] != first })
	for _, handler := range handlers {
		if err = manager.RemoveHandler(context.Background(), handler.Tag()); err != nil {
			_ = instance.Close()
			i.clearScript()
			return err
		}
	}
	for _, handler := range handlers {
		if err = manager.AddHandler(context.Background(), &trackedHandler{Handler: handler, tracker: t}); err != nil {
			_ = instance.Close()
			i.clearScript()
			return err
		}
	}
	internet.ControllersLock.Lock()
	baseControllers := len(internet.Controllers)
	internet.ControllersLock.Unlock()
	if err = instance.Start(); err != nil {
		_ = instance.Close()
		restoreDialerControllers(baseControllers)
		i.clearScript()
		return fmt.Errorf("start Xray: %w", err)
	}
	i.instance, i.tracker = instance, t
	i.savedControllers, i.restoreController = baseControllers, true
	return nil
}

// restoreDialerControllers undoes any dialer controllers Xray's proxy/tun
// appended to the process-global slice without unregistering on Close.
// It clones the prefix instead of mutating the backing array in place so
// any in-flight dial iterating the previous slice header stays safe.
func restoreDialerControllers(count int) {
	internet.ControllersLock.Lock()
	defer internet.ControllersLock.Unlock()
	if count < 0 || count >= len(internet.Controllers) {
		return
	}
	if count == 0 {
		internet.Controllers = nil
		return
	}
	kept := make([]func(network, address string, c syscall.RawConn) error, count)
	copy(kept, internet.Controllers[:count])
	internet.Controllers = kept
}

func (i *Instance) Stats() (int64, int64, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.tracker == nil {
		return 0, 0, false
	}
	return i.tracker.up.Load(), i.tracker.down.Load(), true
}
func (i *Instance) Connections() ([]ConnectionInfo, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.tracker == nil {
		return nil, false
	}
	t := i.tracker
	t.mu.Lock()
	open := make([]*connection, 0, len(t.open))
	for _, c := range t.open {
		open = append(open, c)
	}
	t.mu.Unlock()
	result := make([]ConnectionInfo, 0, len(open))
	for _, c := range open {
		info := c.info
		info.Rule = c.resolveRule(t.router)
		info.Upload, info.Download = c.up.Load(), c.down.Load()
		result = append(result, info)
	}
	sort.Slice(result, func(a, b int) bool { return result[a].Started < result[b].Started })
	return result, true
}
func (i *Instance) RuleHits() ([]int, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.tracker == nil {
		return nil, false
	}
	t := i.tracker
	t.mu.Lock()
	open := make([]*connection, 0, len(t.open))
	for _, c := range t.open {
		open = append(open, c)
	}
	rules := t.rules
	t.mu.Unlock()
	hits := make([]int, rules)
	for _, c := range open {
		if rule := c.resolveRule(t.router); rule >= 0 && rule < len(hits) {
			hits[rule]++
		}
	}
	return hits, true
}
func (i *Instance) CloseConnection(id string) error {
	i.mu.Lock()
	t := i.tracker
	i.mu.Unlock()
	if t == nil {
		return nil
	}
	if id != "" {
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("not a connection id: %q", id)
		}
	}
	t.mu.Lock()
	var closeFns []func()
	for key, c := range t.open {
		if id == "" || id == key {
			closeFns = append(closeFns, c.close)
		}
	}
	t.mu.Unlock()
	for _, closeFn := range closeFns {
		closeFn()
	}
	return nil
}
func (i *Instance) Stop() error { i.mu.Lock(); defer i.mu.Unlock(); return i.stopLocked() }
func (i *Instance) clearScript() {
	if i.scriptDir != "" {
		_ = os.RemoveAll(i.scriptDir)
		i.scriptDir = ""
	}
}
func (i *Instance) stopLocked() error {
	defer i.clearScript()
	if i.instance == nil {
		if i.restoreController {
			restoreDialerControllers(i.savedControllers)
			i.restoreController = false
		}
		return nil
	}
	instance, t := i.instance, i.tracker
	saved, shouldRestore := i.savedControllers, i.restoreController
	i.instance, i.tracker, i.restoreController = nil, nil, false
	t.mu.Lock()
	var closes []func()
	for _, c := range t.open {
		closes = append(closes, c.close)
	}
	t.mu.Unlock()
	for _, closeFn := range closes {
		closeFn()
	}
	err := instance.Close()
	if shouldRestore {
		restoreDialerControllers(saved)
	}
	return err
}

type trackedHandler struct {
	outbound.Handler
	tracker *tracker
}

func (h *trackedHandler) Start() error { return h.Handler.Start() }
func (h *trackedHandler) Dispatch(ctx context.Context, link *transport.Link) {
	inbound := session.InboundFromContext(ctx)
	// Chained outbounds and DNS queries are internal, not additional user
	// connections. Only the original dispatch is counted.
	if inbound == nil || strings.HasPrefix(inbound.Tag, "dns") || ctx.Value(trackingKey{}) != nil {
		h.Handler.Dispatch(ctx, link)
		return
	}
	ctx = context.WithValue(ctx, trackingKey{}, true)
	info := ConnectionInfo{ID: uuid.NewString(), Rule: -1, Outbound: h.Tag(), Started: time.Now().UnixMilli()}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) > 0 {
		target := outbounds[len(outbounds)-1].Target
		info.Destination = target.NetAddr()
		info.Network = strings.ToLower(target.Network.String())
		if target.Address.Family().IsDomain() {
			info.Host = target.Address.Domain()
		}
	}
	if content := session.ContentFromContext(ctx); content != nil {
		info.Protocol = content.Protocol
	}
	routingSnapshot := snapshotRoutingContext(ctx)
	if sources := routingSnapshot.GetSourceIPs(); len(sources) > 0 {
		targetIP := ""
		if targets := routingSnapshot.GetTargetIPs(); len(targets) > 0 {
			targetIP = targets[0].String()
		}
		info.Process = h.tracker.lookupProcess(info.Network, sources[0].String(), uint16(routingSnapshot.GetSourcePort()), targetIP, uint16(routingSnapshot.GetTargetPort()))
	}
	c := &connection{info: info, routingCtx: routingSnapshot}
	c.rule.Store(ruleUnresolved)
	ctx, cancel := context.WithCancel(ctx)
	var once sync.Once
	c.close = func() { once.Do(func() { cancel(); common.Interrupt(link.Reader); common.Interrupt(link.Writer) }) }
	h.tracker.mu.Lock()
	h.tracker.open[info.ID] = c
	route, app := h.tracker.usageCounters(info.Outbound, info.Process)
	h.tracker.mu.Unlock()
	defer func() { c.close(); h.tracker.mu.Lock(); delete(h.tracker.open, info.ID); h.tracker.mu.Unlock() }()
	counted := &transport.Link{
		Reader: &countedReader{Reader: link.Reader, counters: [4]*atomic.Int64{&c.up, &h.tracker.up, &route.up, &app.up}},
		Writer: &countedWriter{Writer: link.Writer, counters: [4]*atomic.Int64{&c.down, &h.tracker.down, &route.down, &app.down}},
	}
	h.Handler.Dispatch(ctx, counted)
}

type trackingKey struct{}

// snapshotRoutingContext copies the session pointers needed by PickRoute so
// lazy rule attribution cannot race with outbound mutation later in Dispatch.
func snapshotRoutingContext(ctx context.Context) *rsession.Context {
	snap := &rsession.Context{}
	if in := session.InboundFromContext(ctx); in != nil {
		copied := *in
		snap.Inbound = &copied
	}
	if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 && outbounds[len(outbounds)-1] != nil {
		copied := *outbounds[len(outbounds)-1]
		snap.Outbound = &copied
	}
	if content := session.ContentFromContext(ctx); content != nil {
		copied := *content
		snap.Content = &copied
	}
	return snap
}
type countedReader struct {
	buf.Reader
	counters [4]*atomic.Int64
}

func (r *countedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	data, err := r.Reader.ReadMultiBuffer()
	size := int64(data.Len())
	for _, counter := range r.counters {
		counter.Add(size)
	}
	return data, err
}
func (r *countedReader) Interrupt() { common.Interrupt(r.Reader) }

type countedWriter struct {
	buf.Writer
	counters [4]*atomic.Int64
}

func (w *countedWriter) WriteMultiBuffer(data buf.MultiBuffer) error {
	size := int64(data.Len())
	err := w.Writer.WriteMultiBuffer(data)
	if err == nil {
		for _, counter := range w.counters {
			counter.Add(size)
		}
	}
	return err
}
func (w *countedWriter) Close() error { return common.Close(w.Writer) }
func (w *countedWriter) Interrupt()   { common.Interrupt(w.Writer) }
