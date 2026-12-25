package app

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rigby-Foundation/Kage/internal/models"
	"github.com/Rigby-Foundation/Kage/internal/storage"
	"google.golang.org/protobuf/encoding/protowire"
)

func testGeoIPDatBytes(entries map[string][]string) []byte {
	var list []byte
	for code, cidrs := range entries {
		var entry []byte
		entry = protowire.AppendTag(entry, 1, protowire.BytesType)
		entry = protowire.AppendBytes(entry, []byte(code))
		for _, raw := range cidrs {
			prefix := netip.MustParsePrefix(raw)
			var cidr []byte
			cidr = protowire.AppendTag(cidr, 1, protowire.BytesType)
			cidr = protowire.AppendBytes(cidr, prefix.Addr().AsSlice())
			cidr = protowire.AppendTag(cidr, 2, protowire.VarintType)
			cidr = protowire.AppendVarint(cidr, uint64(prefix.Bits()))
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendBytes(entry, cidr)
		}
		list = protowire.AppendTag(list, 1, protowire.BytesType)
		list = protowire.AppendBytes(list, entry)
	}
	return list
}

func TestPrepareGeoAssetsDownloadsBuiltInAndPrefersCustom(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", home)
	t.Setenv("APPDATA", home)

	builtInData := testGeoIPDatBytes(map[string][]string{
		"RU": {"5.8.0.0/19"},
		"US": {"3.0.0.0/9"},
	})
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write(builtInData)
	}))
	defer server.Close()

	origURL := builtInGeoURLs[models.SourceGeoIP]
	builtInGeoURLs[models.SourceGeoIP] = server.URL + "/geoip.dat"
	t.Cleanup(func() { builtInGeoURLs[models.SourceGeoIP] = origURL })

	app := &App{}
	settings := models.DefaultSettings()
	settings.RoutingRules = []models.RoutingRule{
		{ID: "ru", Kind: models.SourceGeoIP, Values: []string{"ru"}, Action: models.ActionDirect},
	}

	// First call downloads and caches builtin-geoip.dat.
	assets, custom, _, err := app.prepareGeoAssets(settings)
	if err != nil {
		t.Fatalf("built-in download failed: %v", err)
	}
	if assets[models.SourceGeoIP] != "builtin-geoip.dat" || custom[models.SourceGeoIP] {
		t.Fatalf("got assets=%v custom=%v", assets, custom)
	}
	if hits != 1 {
		t.Fatalf("expected 1 download, got %d", hits)
	}

	// Cached built-in file is reused without downloading again, and fuels code suggestions.
	if _, _, _, err := app.prepareGeoAssets(settings); err != nil {
		t.Fatalf("cached built-in failed: %v", err)
	}
	if hits != 1 {
		t.Fatalf("expected cached file reuse, got %d downloads", hits)
	}
	if codes := app.GetGeoCodes(models.SourceGeoIP); !slices.Equal(codes, []string{"ru", "us"}) {
		t.Fatalf("GetGeoCodes = %v, want [ru us]", codes)
	}

	// Missing country code fails explicitly.
	missingSettings := settings
	missingSettings.RoutingRules = []models.RoutingRule{
		{ID: "zz", Kind: models.SourceGeoIP, Values: []string{"zz"}, Action: models.ActionDirect},
	}
	if _, _, _, err := app.prepareGeoAssets(missingSettings); err == nil {
		t.Fatal("expected unknown country code to fail")
	}

	// Custom geoip.dat takes precedence over built-in when imported.
	customData := testGeoIPDatBytes(map[string][]string{"DE": {"198.51.100.0/24"}})
	customPath := storage.GeoFilePath(models.SourceGeoIP)
	if err := os.MkdirAll(filepath.Dir(customPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customPath, customData, 0o644); err != nil {
		t.Fatal(err)
	}
	settings.GeoFiles = map[string]models.GeoFile{models.SourceGeoIP: {Source: "file", Name: "custom.dat", Codes: 1}}
	settings.RoutingRules = []models.RoutingRule{
		{ID: "de", Kind: models.SourceGeoIP, Values: []string{"de"}, Action: models.ActionDirect},
	}
	assets, custom, _, err = app.prepareGeoAssets(settings)
	if err != nil {
		t.Fatalf("custom geoip failed: %v", err)
	}
	if assets[models.SourceGeoIP] != "geoip.dat" || !custom[models.SourceGeoIP] {
		t.Fatalf("expected custom geoip.dat, got assets=%v custom=%v", assets, custom)
	}
	if codes := app.GetGeoCodes(models.SourceGeoIP); !slices.Equal(codes, []string{"de"}) {
		t.Fatalf("GetGeoCodes after custom import = %v, want [de]", codes)
	}
}
