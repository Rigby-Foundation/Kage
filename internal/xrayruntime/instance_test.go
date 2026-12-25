package xrayruntime

import (
	"syscall"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func TestShouldLogInfoSurfacesErrorsAndDropsChatter(t *testing.T) {
	wantLogged := []string{
		"[Info] app/proxyman/outbound: failed to process outbound traffic > dial tcp: i/o timeout",
		"[Info] [tun] falied to set interface > iface == nil",
		"[Info] [tun] failed to update interface > not found",
		"[Info] [tun] update interface Ethernet 12",
		"[Info] [tun] weak host send turned off for IPv4 on Ethernet",
		"[Info] failed to apply external controller > bind error",
	}
	for _, msg := range wantLogged {
		if !shouldLogInfo(msg) {
			t.Errorf("expected diagnostic INFO line to be logged: %q", msg)
		}
	}

	wantDropped := []string{
		"[Info] proxy/tun: processing from tcp:172.19.0.1:51234 to tcp:1.1.1.1:443",
		"[Info] app/dispatcher: sniffed domain: example.com",
		"[Info] app/dispatcher: taking detour [direct] for [tcp:1.1.1.1:443]",
		"[Info] proxy/freedom: opening connection to tcp:1.1.1.1:443",
	}
	for _, msg := range wantDropped {
		if shouldLogInfo(msg) {
			t.Errorf("expected noisy INFO chatter to be filtered: %q", msg)
		}
	}
}

func TestRestoreDialerControllersClearsLeakedEntriesWithoutMutatingOldSlice(t *testing.T) {
	internet.ControllersLock.Lock()
	original := internet.Controllers
	internet.Controllers = nil
	internet.ControllersLock.Unlock()
	t.Cleanup(func() {
		internet.ControllersLock.Lock()
		internet.Controllers = original
		internet.ControllersLock.Unlock()
	})

	noop := func(string, string, syscall.RawConn) error { return nil }
	_ = internet.RegisterDialerController(noop)
	_ = internet.RegisterDialerController(noop)
	_ = internet.RegisterDialerController(noop)

	internet.ControllersLock.Lock()
	snapshot := internet.Controllers
	internet.ControllersLock.Unlock()

	restoreDialerControllers(1)

	internet.ControllersLock.Lock()
	remaining := len(internet.Controllers)
	internet.ControllersLock.Unlock()
	if remaining != 1 {
		t.Fatalf("got %d controllers after restore, want 1", remaining)
	}
	// Old snapshot must stay callable without nil entries for any in-flight dial.
	for i, fn := range snapshot {
		if fn == nil {
			t.Fatalf("old slice entry %d was zeroed in place", i)
		}
	}
}
