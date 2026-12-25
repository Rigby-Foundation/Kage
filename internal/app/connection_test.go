package app

import (
	"errors"
	"testing"

	"github.com/Rigby-Foundation/Kage/internal/models"
	"github.com/Rigby-Foundation/Kage/internal/xrayconfig"
)

func TestLocalFailureStopsTheServerHunt(t *testing.T) {
	cases := []struct {
		err    error
		reason string
	}{
		// The tester's Windows log, verbatim.
		{errors.New("start sing-box service: start inbound/tun[tun-in]: configure tun interface: The system cannot find the file specified."), ReasonAdapter},
		{errors.New("start inbound/mixed[mixed-in]: listen tcp 127.0.0.1:7890: bind: address already in use"), ReasonLocal},
		{errors.New("start service: Access is denied."), ReasonLocal},
		// Config, routing, geo, and Lua script errors fail identically on every server.
		{errors.New("rule r1: geoip:ru requires an imported geoip.dat database"), ReasonLocal},
		{errors.New("create Xray: failed to prepare routing script: compile error: register overflow(too many local variables)"), ReasonLocal},
		{errors.New("create Xray: illegal ip rule: ext:geoip.dat:xx > failed to check code XX from geoip.dat"), ReasonLocal},
		{xrayconfig.ErrLocalConfig, ReasonLocal},
		// A server's own problem: the next server may well work.
		{errors.New("vless: parse outbound: missing uuid"), ""},
		{errors.New("initialize outbound[proxy]: unknown transport"), ""},
	}
	for _, c := range cases {
		reason, local := localFailure(c.err)
		if reason != c.reason || local != (c.reason != "") {
			t.Errorf("%q: got (%q, %v), want %q", c.err, reason, local, c.reason)
		}
	}
}

func TestServerFallbackDefaultAndManualMode(t *testing.T) {
	profiles := []models.Profile{
		{ID: "a", Name: "A", SourceDomain: "sub.example", ConfigLink: "vless://00000000-0000-0000-0000-000000000000@a.example:443"},
		{ID: "b", Name: "B", SourceDomain: "sub.example", ConfigLink: "vless://00000000-0000-0000-0000-000000000000@b.example:443"},
	}
	app := &App{}

	// Default settings have server fallback off in both manual and auto modes.
	defaults := models.DefaultSettings()
	defaults.Normalize()
	if defaults.ServerFallbackOn() {
		t.Fatal("ServerFallback should default to off")
	}

	plan, err := app.planConnection(profiles, defaults, "sub.example", ModeManual, "b")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.order) != 1 || plan.order[0] != "b" || plan.resilient {
		t.Fatalf("manual default: got %+v, want only b", plan)
	}

	// Even with server fallback explicitly enabled, a manually selected server
	// must not silently switch to another server.
	on := true
	settings := models.AppSettings{ServerFallback: &on}
	plan, err = app.planConnection(profiles, settings, "sub.example", ModeManual, "b")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.order) != 1 || plan.order[0] != "b" || plan.resilient {
		t.Fatalf("manual with fallback on: got %+v, want only b", plan)
	}

	// Auto mode only falls back when ServerFallback is explicitly enabled.
	plan, err = app.planConnection(profiles, defaults, "sub.example", ModeAuto, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.order) != 1 || plan.resilient {
		t.Fatalf("auto default: got %+v, want 1 non-resilient candidate", plan)
	}

	plan, err = app.planConnection(profiles, settings, "sub.example", ModeAuto, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.order) != 2 || !plan.resilient {
		t.Fatalf("auto with fallback on: got %+v, want 2 resilient candidates", plan)
	}
}

func TestProxyChainExitSelection(t *testing.T) {
	profiles := []models.Profile{
		{ID: "main", SourceDomain: "main.example", ConfigLink: "vless://00000000-0000-0000-0000-000000000000@main.example:443"},
		{ID: "hop", SourceDomain: "other.example", ConfigLink: "vless://00000000-0000-0000-0000-000000000000@hop.example:443"},
		{ID: "exit", SourceDomain: "other.example", ConfigLink: "vless://00000000-0000-0000-0000-000000000000@exit.example:443"},
	}
	cases := []struct {
		name    string
		enabled bool
		hops    []string
		exit    string
		mode    string
		want    string
		wantErr bool
	}{
		{name: "explicit exit in another subscription", enabled: true, hops: []string{"hop"}, exit: "exit", mode: ModeAuto, want: "exit"},
		{name: "explicit exit without intermediate hops", enabled: true, exit: "exit", mode: ModeAuto, want: "exit"},
		{name: "disabled chain uses connection page", exit: "exit", mode: ModeManual, want: "main"},
		{name: "default exit uses connection page", enabled: true, hops: []string{"hop"}, mode: ModeManual, want: "main"},
		{name: "missing exit", enabled: true, hops: []string{"hop"}, exit: "removed", mode: ModeAuto, wantErr: true},
		{name: "exit already in chain", enabled: true, hops: []string{"hop"}, exit: "hop", mode: ModeAuto, wantErr: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			off := false
			settings := models.AppSettings{
				ProxyChainEnabled: test.enabled,
				ProxyChain:        test.hops,
				ProxyChainExit:    test.exit,
				ServerFallback:    &off,
			}
			app := &App{}
			plan, err := app.planConnection(profiles, settings, "main.example", test.mode, "main")
			if test.wantErr {
				if err == nil {
					t.Fatal("expected invalid chain exit to be rejected")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.order) != 1 || plan.order[0] != test.want || plan.resilient {
				t.Fatalf("got plan %+v, want only %s", plan, test.want)
			}
		})
	}
}
