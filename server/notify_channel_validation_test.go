package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

// This file pins the exact create/update channel validation contract (analysis
// S11 / ticket 07): status code, error text and the order in which the validation
// blocks run. A request that violates several rules must keep failing on the same
// rule as before the shared-helper refactor.

// notifyWantErrBody renders the body writeErr produces for msg, including the
// encoder's trailing newline, so assertions compare bytes, not substrings.
func notifyWantErrBody(msg string) string {
	raw, _ := json.Marshal(map[string]any{"error": msg})
	return string(raw) + "\n"
}

func notifyAssertErr(t *testing.T, r *httptest.ResponseRecorder, wantMsg string) {
	t.Helper()
	if r.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", r.Code, r.Body)
	}
	if got, want := r.Body.String(), notifyWantErrBody(wantMsg); got != want {
		t.Fatalf("error body changed\n got: %s\nwant: %s", got, want)
	}
}

func notifyChannelCount(t *testing.T, f *notifyFixture) int {
	t.Helper()
	var n int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_channels`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNotifyChannelAPICreateValidationExact(t *testing.T) {
	f := newNotifyFixture(t)
	kindErr := "invalid channel type, available: " + strings.Join(notify.Kinds(), " / ")
	filterErr := `invalid min_severity "nope"; valid values: low / medium / high / critical, or empty for no threshold`
	webhook := map[string]any{"webhook": "https://oapi.dingtalk.com/robot/send?access_token=abc"}

	body := func(v map[string]any) string {
		raw, _ := json.Marshal(v)
		return string(raw)
	}
	cases := []struct {
		name string
		body string
		want string
	}{
		{"invalid kind", body(map[string]any{"name": "x", "kind": "nope", "config": map[string]any{}}), kindErr},
		{"missing kind", body(map[string]any{"name": "x", "config": map[string]any{}}), kindErr},
		{"missing name", body(map[string]any{"kind": notify.KindDingTalk, "config": webhook}), "channel name is required"},
		{"blank name", body(map[string]any{"name": "   ", "kind": notify.KindDingTalk, "config": webhook}), "channel name is required"},
		{"missing webhook", body(map[string]any{"name": "x", "kind": notify.KindDingTalk, "config": map[string]any{}}), "missing Webhook address"},
		{"invalid webhook scheme", body(map[string]any{"name": "x", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": "file:///etc/passwd"}}), `invalid Webhook address: only http/https are supported, got "file"`},
		{"invalid mode", body(map[string]any{"name": "x", "kind": notify.KindDingTalk, "mode": "sometimes", "config": webhook}), "invalid delivery mode, available: realtime / digest"},
		{"negative rate", body(map[string]any{"name": "x", "kind": notify.KindDingTalk, "rate_per_min": -1, "config": webhook}), "rate limit must not be negative"},
		{"invalid filter", body(map[string]any{"name": "x", "kind": notify.KindDingTalk, "config": webhook, "filter": map[string]any{"min_severity": "nope"}}), filterErr},
		// Ordering: create checks the name before the config, the mode and the
		// rate. A request with every problem must still report the name.
		{"several problems reports the name first", body(map[string]any{
			"name": "  ", "kind": notify.KindDingTalk, "mode": "sometimes", "rate_per_min": -3,
			"config": map[string]any{}, "filter": map[string]any{"min_severity": "nope"},
		}), "channel name is required"},
		// Ordering: with a valid name, the config error precedes the mode error.
		{"several problems reports the config before the mode", body(map[string]any{
			"name": "x", "kind": notify.KindDingTalk, "mode": "sometimes", "config": map[string]any{},
		}), "missing Webhook address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := notifyChannelCount(t, f)
			r := f.request("POST", "/api/notify/channels", tc.body)
			notifyAssertErr(t, r, tc.want)
			if after := notifyChannelCount(t, f); after != before {
				t.Fatalf("a rejected create must not persist a channel (%d -> %d)", before, after)
			}
		})
	}

	// Malformed JSON is rejected before any validation block.
	r := f.request("POST", "/api/notify/channels", "{")
	if r.Code != 400 || !strings.HasPrefix(r.Body.String(), `{"error":"request body is not valid JSON: `) {
		t.Fatalf("malformed body response changed: %d %s", r.Code, r.Body)
	}

	// Explicit 0 is a valid "no rate limit" configuration, not "use the default".
	zero := f.createChannel(t, map[string]any{"name": "zero rate", "kind": notify.KindDingTalk, "rate_per_min": 0, "config": webhook})
	if got := f.channel(t, zero).RatePerMin; got != 0 {
		t.Fatalf("rate_per_min 0 must be kept as no-limit, got %d", got)
	}
	// Absent rate_per_min falls back to the channel default.
	def := f.createChannel(t, map[string]any{"name": "default rate", "kind": notify.KindDingTalk, "config": webhook})
	if got, want := f.channel(t, def).RatePerMin, mustNotifyChannel(t, notify.KindDingTalk).DefaultRatePerMin(); got != want {
		t.Fatalf("absent rate_per_min should use the channel default %d, got %d", want, got)
	}
}

func mustNotifyChannel(t *testing.T, kind string) notify.Channel {
	t.Helper()
	ch, ok := notify.Get(kind)
	if !ok {
		t.Fatalf("channel kind %q is not registered", kind)
	}
	return ch
}

func TestNotifyChannelAPIUpdateValidationExact(t *testing.T) {
	f := newNotifyFixture(t)
	chID := f.createChannel(t, map[string]any{
		"name":         "base",
		"kind":         notify.KindDingTalk,
		"mode":         "realtime",
		"rate_per_min": 20,
		"config":       map[string]any{"webhook": "https://oapi.dingtalk.com/robot/send?access_token=abc", "secret": "SECabcdef"},
		"filter":       map[string]any{"min_severity": "high"},
	})
	base := f.channel(t, chID)
	baseCfg := f.channelConfig(t, chID)

	kindErr := "invalid channel type, available: " + strings.Join(notify.Kinds(), " / ")
	filterErr := `invalid min_severity "nope"; valid values: low / medium / high / critical, or empty for no threshold`
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"invalid kind", map[string]any{"kind": "nope"}, kindErr},
		{"empty name", map[string]any{"name": ""}, "channel name must not be empty"},
		{"blank name", map[string]any{"name": "   "}, "channel name must not be empty"},
		{"invalid webhook scheme", map[string]any{"config": map[string]any{"webhook": "file:///etc/passwd", "secret": "new"}}, `invalid Webhook address: only http/https are supported, got "file"`},
		{"invalid mode", map[string]any{"mode": "sometimes"}, "invalid delivery mode, available: realtime / digest"},
		{"negative rate", map[string]any{"rate_per_min": -1}, "rate limit must not be negative"},
		{"invalid filter", map[string]any{"filter": map[string]any{"min_severity": "nope"}}, filterErr},
		// Ordering: update validates the (merged) config before the name, unlike
		// create. A request with a bad address and a blank name reports the
		// address.
		{"several problems reports the config before the name", map[string]any{
			"name":   "",
			"mode":   "sometimes",
			"config": map[string]any{"webhook": "file:///etc/passwd", "secret": "new"},
		}, `invalid Webhook address: only http/https are supported, got "file"`},
		// With the config untouched, the name still precedes the mode and rate.
		{"several problems reports the name before the mode", map[string]any{
			"name": "", "mode": "sometimes", "rate_per_min": -3,
			"filter": map[string]any{"min_severity": "nope"},
		}, "channel name must not be empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.body)
			r := f.request("PATCH", fmt.Sprintf("/api/notify/channels/%d", chID), string(raw))
			notifyAssertErr(t, r, tc.want)

			// A rejected PATCH must not have persisted anything.
			cur := f.channel(t, chID)
			if cur.Name != base.Name || cur.Kind != base.Kind || cur.Mode != base.Mode || cur.RatePerMin != base.RatePerMin {
				t.Fatalf("rejected update changed scalar fields: %+v", cur)
			}
			if got := f.channelConfig(t, chID); !reflect.DeepEqual(got, baseCfg) {
				t.Fatalf("rejected update changed config: %v", got)
			}
			if string(cur.Filter) != string(base.Filter) {
				t.Fatalf("rejected update changed filter: %s", cur.Filter)
			}
		})
	}

	r := f.request("PATCH", fmt.Sprintf("/api/notify/channels/%d", chID), "{")
	if r.Code != 400 || !strings.HasPrefix(r.Body.String(), `{"error":"request body is not valid JSON: `) {
		t.Fatalf("malformed body response changed: %d %s", r.Code, r.Body)
	}

	// Explicit 0 must be stored as no-limit rather than replaced by the default.
	body, _ := json.Marshal(map[string]any{"rate_per_min": 0, "mode": "digest", "filter": map[string]any{"min_severity": "critical"}})
	r = f.request("PATCH", fmt.Sprintf("/api/notify/channels/%d", chID), string(body))
	if r.Code != 200 {
		t.Fatalf("valid update failed %d: %s", r.Code, r.Body)
	}
	if got, want := r.Body.String(), fmt.Sprintf("{\"id\":%d}\n", chID); got != want {
		t.Fatalf("update success body changed: got %q want %q", got, want)
	}
	cur := f.channel(t, chID)
	if cur.RatePerMin != 0 {
		t.Fatalf("rate_per_min 0 should be stored as 0, got %d", cur.RatePerMin)
	}
	if cur.Mode != "digest" {
		t.Fatalf("mode should be updated, got %q", cur.Mode)
	}
	if cur.Name != "base" {
		t.Fatalf("absent name/kind/enabled must keep their values, got %q", cur.Name)
	}
}
