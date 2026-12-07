package learning

import (
	"os"
	"path/filepath"
	"testing"

	"openappsec.io/smartsync-service/models"
)

// NginxionS: the thresholds of the learning put together come from a JSON file that NginxionS writes (the settings of
// the GUI); the file is read before every sync, so its content is untrusted input. The fuzzer feeds it arbitrary
// bytes: the reader must answer with the values of upstream, never panic and never hang (a malformed file, a value
// out of range, a wrong type, a huge number, a deep nesting).
func FuzzSettingsOfNginxions(f *testing.F) {
	seeds := []string{
		`{}`,
		`{"minSources": 5, "minSourcesTypes": 20, "minIntervals": 3, "ratioThreshold": 0.6}`,
		`{"minSources": 1, "minIntervals": 0, "ratioThreshold": 7}`,
		`{"minSources": "many", "ratioThreshold": "half"}`,
		`{"minSources": 9223372036854775807, "minIntervals": -9223372036854775808}`,
		`{"ratioThreshold": 1e308}`,
		`{"minSources": null, "minSourcesTypes": null}`,
		`not json`,
		``,
		`[]`,
		`null`,
		`{"minSources": {"a": {"b": {"c": 1}}}}`,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	base := models.ConfidenceParams{MinSources: 3, MinIntervals: 5, RatioThreshold: 0.8}
	f.Fuzz(func(t *testing.T, content string) {
		dir := t.TempDir()
		file := filepath.Join(dir, "settings.json")
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		t.Setenv(settingsEnv, file)

		settings := readNginxionsSettings()
		// the values of upstream are kept for what is missing, out of range or of a wrong type
		got := withSettings(base, false, settings)
		if got.MinSources < base.MinSources && settings.MinSources == nil {
			t.Fatalf("minSources below the default without a value: %+v", got)
		}
		if got.MinIntervals < base.MinIntervals && settings.MinIntervals == nil {
			t.Fatalf("minIntervals below the default without a value: %+v", got)
		}
		if got.RatioThreshold < base.RatioThreshold && settings.RatioThreshold == nil {
			t.Fatalf("ratioThreshold below the default without a value: %+v", got)
		}
		// a value of the file that is in range is taken
		if s := settings.MinSources; s != nil && *s >= 2 && *s <= 1000 && got.MinSources != *s {
			t.Fatalf("minSources not taken: %+v", got)
		}
		if s := settings.MinIntervals; s != nil && *s >= 1 && *s <= 100 && got.MinIntervals != *s {
			t.Fatalf("minIntervals not taken: %+v", got)
		}
		if r := settings.RatioThreshold; r != nil && *r >= 0.1 && *r <= 1 && got.RatioThreshold != *r {
			t.Fatalf("ratioThreshold not taken: %+v", got)
		}
		// the same for the types of the sources
		_ = withSettings(base, true, settings)
	})
}
