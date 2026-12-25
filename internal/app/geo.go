package app

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Rigby-Foundation/Kage/internal/geodat"
	"github.com/Rigby-Foundation/Kage/internal/models"
	"github.com/Rigby-Foundation/Kage/internal/storage"
)

// ---------------------------------------------------------------------------
// Custom geo files
// ---------------------------------------------------------------------------

// maxGeoFileSize bounds a geo file read or download. A full geosite.dat is
// around 70 MB today; this leaves room without letting a wrong URL fill the
// disk.
const maxGeoFileSize = 256 << 20

// builtInGeoMaxAge is how long an auto-downloaded built-in geo database is
// reused before checking for a newer copy.
const builtInGeoMaxAge = 7 * 24 * time.Hour

// builtInGeoURLs points to the standard Xray geoip.dat and geosite.dat
// releases used when the user has not imported their own file.
var builtInGeoURLs = map[string]string{
	models.SourceGeoIP:   "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
	models.SourceGeoSite: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
}

// geoCodes caches each kind's code list for suggestions, keyed by the file's
// path and modification time so switching or replacing a file refreshes it.
type geoCodes struct {
	mu      sync.Mutex
	entries map[string]geoCodeEntry
}

type geoCodeEntry struct {
	path     string
	modified time.Time
	codes    []string
}

var geoCodeCache = geoCodes{entries: map[string]geoCodeEntry{}}

// ImportGeoFile lets the user pick a geoip.dat or geosite.dat. Which of the
// two it is, is read from the file itself.
func (a *App) ImportGeoFile() (models.AppSettings, error) {
	if a.app == nil {
		return a.GetSettings(), fmt.Errorf("application is not ready")
	}
	dialog := a.app.Dialog.OpenFile().
		SetTitle("Choose geoip.dat or geosite.dat").
		CanChooseFiles(true).
		AddFilter("V2Ray geo data", "*.dat")
	if a.window != nil {
		dialog = dialog.AttachToWindow(a.window)
	}
	picked, err := dialog.PromptForSingleSelection()
	if err != nil || picked == "" {
		return a.GetSettings(), err
	}

	file, err := os.Open(picked)
	if err != nil {
		return a.GetSettings(), err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxGeoFileSize+1))
	if err != nil {
		return a.GetSettings(), err
	}
	return a.installGeoFile(data, models.GeoFile{Source: "file", Name: filepath.Base(picked)})
}

// DownloadGeoFile fetches a geoip.dat or geosite.dat from a URL — the way
// Happ and most Xray clients are pointed at theirs.
func (a *App) DownloadGeoFile(rawURL string) (models.AppSettings, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return a.GetSettings(), fmt.Errorf("enter an http or https address")
	}

	data, err := a.downloadGeoBytes(parsed.String())
	if err != nil {
		return a.GetSettings(), err
	}

	name := path.Base(parsed.Path)
	if name == "" || name == "/" || name == "." {
		name = parsed.Host
	}
	return a.installGeoFile(data, models.GeoFile{Source: "url", Name: name, URL: parsed.String()})
}

func (a *App) downloadGeoBytes(rawURL string) ([]byte, error) {
	client := &http.Client{Timeout: 3 * time.Minute}
	request, err := http.NewRequestWithContext(a.context(), http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("download failed: the server answered %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxGeoFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	if len(data) > maxGeoFileSize {
		return nil, fmt.Errorf("the file is larger than %d MB", maxGeoFileSize>>20)
	}
	return data, nil
}

func writeAtomicFile(target string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	temporary := target + ".part"
	if err := os.WriteFile(temporary, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(temporary, target); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

// installGeoFile validates a geo file, stores it as its kind, and records it.
func (a *App) installGeoFile(data []byte, info models.GeoFile) (models.AppSettings, error) {
	if len(data) > maxGeoFileSize {
		return a.GetSettings(), fmt.Errorf("the file is larger than %d MB", maxGeoFileSize>>20)
	}
	kind, err := geodat.DetectKind(data)
	if err != nil {
		if errors.Is(err, geodat.ErrNotDat) {
			return a.GetSettings(), fmt.Errorf("that is not a geoip.dat or geosite.dat file")
		}
		return a.GetSettings(), err
	}
	codes, err := geodat.Codes(data)
	if err != nil {
		return a.GetSettings(), err
	}

	// Through a temporary file, so a failed write never leaves half a file
	// where a working one was.
	if err := writeAtomicFile(storage.GeoFilePath(string(kind)), data); err != nil {
		return a.GetSettings(), err
	}

	info.Codes = len(codes)
	info.UpdatedAt = time.Now().Unix()
	settings := a.GetSettings()
	files := make(map[string]models.GeoFile, len(settings.GeoFiles)+1)
	for key, value := range settings.GeoFiles {
		files[key] = value
	}
	files[string(kind)] = info
	settings.GeoFiles = files
	return a.SaveSettings(settings)
}

// RemoveGeoFile goes back to the built-in rule-sets for one kind.
func (a *App) RemoveGeoFile(kind string) (models.AppSettings, error) {
	if kind != string(geodat.GeoIP) && kind != string(geodat.GeoSite) {
		return a.GetSettings(), fmt.Errorf("unknown geo kind %q", kind)
	}
	if err := os.Remove(storage.GeoFilePath(kind)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return a.GetSettings(), err
	}
	settings := a.GetSettings()
	files := map[string]models.GeoFile{}
	for key, value := range settings.GeoFiles {
		if key != kind {
			files[key] = value
		}
	}
	settings.GeoFiles = files
	return a.SaveSettings(settings)
}

// GetGeoCodes lists the codes in the active geo file of one kind (custom if
// imported, otherwise the cached built-in copy), for suggestions while typing.
func (a *App) GetGeoCodes(kind string) []string {
	filePath := storage.GeoFilePath(kind)
	stat, err := os.Stat(filePath)
	if err != nil {
		filePath = storage.BuiltinGeoFilePath(kind)
		stat, err = os.Stat(filePath)
		if err != nil {
			return []string{}
		}
	}

	geoCodeCache.mu.Lock()
	defer geoCodeCache.mu.Unlock()
	if entry, ok := geoCodeCache.entries[kind]; ok && entry.path == filePath && entry.modified.Equal(stat.ModTime()) {
		return entry.codes
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return []string{}
	}
	codes, err := geodat.Codes(data)
	if err != nil {
		return []string{}
	}
	geoCodeCache.entries[kind] = geoCodeEntry{path: filePath, modified: stat.ModTime(), codes: codes}
	return codes
}

// prepareGeoAssets resolves the native .dat file for every geoip/geosite kind
// referenced by the routing graph. When the user has not imported their own
// database, the standard built-in geoip.dat / geosite.dat is downloaded and
// cached in storage.GeoDir so Xray loads codes directly via ext:<file>:<code>
// without expanding thousands of entries into Lua.
func (a *App) prepareGeoAssets(settings models.AppSettings) (assets map[string]string, custom map[string]bool, warnings []string, err error) {
	assets = map[string]string{}
	custom = map[string]bool{}

	wanted := map[string][]string{}
	for _, rule := range settings.UsableRules() {
		for _, matcher := range rule.Matchers() {
			if matcher.Kind == models.SourceGeoIP || matcher.Kind == models.SourceGeoSite {
				wanted[matcher.Kind] = append(wanted[matcher.Kind], matcher.Values...)
			}
		}
	}

	for _, kind := range []string{models.SourceGeoIP, models.SourceGeoSite} {
		values := wanted[kind]
		if len(values) == 0 {
			continue
		}

		var filePath string
		var data []byte
		if _, imported := settings.GeoFiles[kind]; imported {
			candidate := storage.GeoFilePath(kind)
			readData, readErr := os.ReadFile(candidate)
			if readErr == nil {
				custom[kind] = true
				filePath, data = candidate, readData
			} else {
				warnings = append(warnings, fmt.Sprintf("Custom %s.dat is missing; using the built-in database.", kind))
			}
		}

		if filePath == "" {
			filePath = storage.BuiltinGeoFilePath(kind)
			stat, statErr := os.Stat(filePath)
			if statErr != nil || time.Since(stat.ModTime()) > builtInGeoMaxAge {
				if statErr != nil {
					a.appendLog(fmt.Sprintf("Downloading built-in %s.dat", kind))
				}
				downloaded, dlErr := a.downloadBuiltInGeo(kind)
				if dlErr != nil {
					if statErr != nil {
						return nil, custom, warnings, fmt.Errorf("could not download built-in %s.dat (%v); import %s.dat in Routing → Geo data or check your connection", kind, dlErr, kind)
					}
					warnings = append(warnings, fmt.Sprintf("Could not update built-in %s.dat (%v); using the copy from %s.", kind, dlErr, stat.ModTime().Format("2006-01-02")))
				} else if writeErr := writeAtomicFile(filePath, downloaded); writeErr != nil {
					if statErr != nil {
						return nil, custom, warnings, fmt.Errorf("could not save built-in %s.dat: %w", kind, writeErr)
					}
					warnings = append(warnings, fmt.Sprintf("Could not update built-in %s.dat: %v", kind, writeErr))
				} else {
					data = downloaded
				}
			}
			if data == nil {
				readData, readErr := os.ReadFile(filePath)
				if readErr != nil {
					return nil, custom, warnings, fmt.Errorf("could not read %s.dat: %w", kind, readErr)
				}
				data = readData
			}
		}

		available, codeErr := geodat.Codes(data)
		if codeErr != nil {
			return nil, custom, warnings, fmt.Errorf("could not read %s.dat: %w", kind, codeErr)
		}
		present := make(map[string]bool, len(available))
		for _, code := range available {
			present[code] = true
		}
		for _, value := range values {
			code := strings.ToLower(value)
			if kind == models.SourceGeoSite {
				code = geodat.ParseQuery(value).Code
			}
			if !present[code] {
				if custom[kind] {
					return nil, custom, warnings, fmt.Errorf("%s:%s is absent from the imported %s.dat database", kind, value, kind)
				}
				return nil, custom, warnings, fmt.Errorf("%s:%s is not in %s.dat", kind, value, kind)
			}
		}
		assets[kind] = filepath.Base(filePath)
	}
	return assets, custom, warnings, nil
}

func (a *App) downloadBuiltInGeo(kind string) ([]byte, error) {
	rawURL := builtInGeoURLs[kind]
	if rawURL == "" {
		return nil, fmt.Errorf("no built-in source for %s", kind)
	}
	data, err := a.downloadGeoBytes(rawURL)
	if err != nil {
		return nil, err
	}
	detected, err := geodat.DetectKind(data)
	if err != nil {
		return nil, err
	}
	if string(detected) != kind {
		return nil, fmt.Errorf("downloaded %s.dat contains %s data instead", kind, detected)
	}
	return data, nil
}
