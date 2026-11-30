package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// This file pins the current, **deliberately divergent** behavior of the notify
// settings readers (analysis S10 / ticket 07). The readers are grouped in one
// place by the refactor, but they do not all observe the same value today:
//
//   - the settings page / GET /api/settings trims nothing from the base URL and
//     parses the digest interval with Atoi (whole value must be an integer);
//   - the delivery engine and the channel test endpoint trim trailing slashes
//     from the base URL, and the engine parses the digest interval with Sscanf
//     (leading integer; trailing junk is ignored);
//   - GET /api/notify/meta echoes both settings as raw strings.
//
// The tests below must keep passing unchanged after the S10 refactor: they are
// the contract for "every caller keeps observing exactly what it observes
// today".

// setRawNotifySetting writes a raw value for a notify setting and restores the
// previous state when the (sub)test ends. A nil value deletes the key, so the
// "setting missing" case is covered too.
func setRawNotifySetting(t *testing.T, pg *db.DB, key string, value *string) {
	t.Helper()
	prev, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			if err := pg.SetSetting(key, prev); err != nil {
				t.Errorf("failed to restore %s: %v", key, err)
			}
			return
		}
		if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Errorf("failed to clear %s: %v", key, err)
		}
	})
	if value == nil {
		if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := pg.SetSetting(key, *value); err != nil {
		t.Fatal(err)
	}
}

func notifySettingPtr(v string) *string { return &v }

// notifyMetaPublicBaseURL reads public_base_url out of GET /api/notify/meta and
// asserts it is a JSON string (the meta endpoint echoes the raw setting, it does
// not parse it).
func notifyMetaPublicBaseURL(t *testing.T, request func(string, string, string) *httptest.ResponseRecorder) string {
	t.Helper()
	r := request("GET", "/api/notify/meta", "")
	if r.Code != 200 {
		t.Fatalf("meta failed %d: %s", r.Code, r.Body)
	}
	var meta struct {
		PublicBaseURL *string `json:"public_base_url"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.PublicBaseURL == nil {
		t.Fatalf("meta.public_base_url should be a JSON string, got %s", r.Body)
	}
	return *meta.PublicBaseURL
}

func TestNotifyBaseURLReaders(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	n := newNotifier(s)

	cases := []struct {
		name     string
		stored   *string
		wantRaw  string // settingsPayload + meta: exactly the stored value
		wantTrim string // notifierBaseURL + Notifier.publicBaseURL: trailing slashes stripped
	}{
		{"missing", nil, "", ""},
		{"empty", notifySettingPtr(""), "", ""},
		{"normal", notifySettingPtr("https://artex.example.com"), "https://artex.example.com", "https://artex.example.com"},
		{"trailing slash kept raw, trimmed by the engine", notifySettingPtr("https://artex.example.com/"), "https://artex.example.com/", "https://artex.example.com"},
		{"several trailing slashes", notifySettingPtr("https://artex.example.com///"), "https://artex.example.com///", "https://artex.example.com"},
		{"malformed still passes through", notifySettingPtr("not a url"), "not a url", "not a url"},
		{"surrounding spaces are not trimmed", notifySettingPtr("  https://artex.example.com/  "), "  https://artex.example.com/  ", "  https://artex.example.com/  "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setRawNotifySetting(t, pg, settingNotifyPublicBaseURL, tc.stored)
			if got := notifyPublicBaseURL(pg); got != tc.wantRaw {
				t.Errorf("notifyPublicBaseURL = %q, want %q", got, tc.wantRaw)
			}
			if got := s.notifierBaseURL(pg); got != tc.wantTrim {
				t.Errorf("notifierBaseURL = %q, want %q", got, tc.wantTrim)
			}
			if got := n.publicBaseURL(); got != tc.wantTrim {
				t.Errorf("Notifier.publicBaseURL = %q, want %q", got, tc.wantTrim)
			}
			if got := s.settingsPayload()["notify_public_base_url"]; got != tc.wantRaw {
				t.Errorf("settingsPayload[notify_public_base_url] = %v, want %q", got, tc.wantRaw)
			}
			if got := notifyMetaPublicBaseURL(t, request); got != tc.wantRaw {
				t.Errorf("meta.public_base_url = %q, want the raw value %q", got, tc.wantRaw)
			}
		})
	}
}

func TestNotifyDigestReaders(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	n := newNotifier(s)

	const def = notifyDefaultDigestMinutes
	cases := []struct {
		name       string
		stored     *string
		wantMin    int           // settingsPayload: Atoi semantics, positive floor
		wantWindow time.Duration // engine: Sscanf-prefix semantics
		wantRaw    string        // meta: raw echo
	}{
		{"missing", nil, def, time.Duration(def) * time.Minute, ""},
		{"empty", notifySettingPtr(""), def, time.Duration(def) * time.Minute, ""},
		{"normal", notifySettingPtr("15"), 15, 15 * time.Minute, "15"},
		{"surrounding spaces", notifySettingPtr(" 30 "), 30, 30 * time.Minute, " 30 "},
		{"malformed", notifySettingPtr("abc"), def, time.Duration(def) * time.Minute, "abc"},
		// The divergence S10 documented: Atoi rejects the trailing junk and
		// falls back to the default, Sscanf accepts the leading 60. Preserved.
		{"malformed with numeric prefix diverges", notifySettingPtr("60abc"), def, 60 * time.Minute, "60abc"},
		{"inner space diverges", notifySettingPtr("3 0"), def, 3 * time.Minute, "3 0"},
		{"zero", notifySettingPtr("0"), def, time.Duration(def) * time.Minute, "0"},
		{"negative", notifySettingPtr("-5"), def, time.Duration(def) * time.Minute, "-5"},
		// Readers do not clamp to the 1..1440 range the settings writer enforces.
		{"above the writer's maximum", notifySettingPtr("1441"), 1441, 1441 * time.Minute, "1441"},
		{"integer overflow", notifySettingPtr("99999999999999999999"), def, time.Duration(def) * time.Minute, "99999999999999999999"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setRawNotifySetting(t, pg, settingNotifyDigestMinutes, tc.stored)
			if got := notifyDigestIntervalMin(pg); got != tc.wantMin {
				t.Errorf("notifyDigestIntervalMin = %d, want %d", got, tc.wantMin)
			}
			if got := n.digestInterval(); got != tc.wantWindow {
				t.Errorf("Notifier.digestInterval = %v, want %v", got, tc.wantWindow)
			}
			if got := s.settingsPayload()["notify_digest_interval_min"]; got != tc.wantMin {
				t.Errorf("settingsPayload[notify_digest_interval_min] = %v (%T), want the int %d", got, got, tc.wantMin)
			}
			r := request("GET", "/api/notify/meta", "")
			if r.Code != 200 {
				t.Fatalf("meta failed %d: %s", r.Code, r.Body)
			}
			var meta struct {
				DigestInterval *string `json:"digest_interval_min"`
			}
			if err := json.Unmarshal(r.Body.Bytes(), &meta); err != nil {
				t.Fatal(err)
			}
			if meta.DigestInterval == nil {
				t.Fatalf("meta.digest_interval_min should be a JSON string, got %s", r.Body)
			}
			if *meta.DigestInterval != tc.wantRaw {
				t.Errorf("meta.digest_interval_min = %q, want the raw value %q", *meta.DigestInterval, tc.wantRaw)
			}
		})
	}
}
