package oob

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startTestControl(t *testing.T) (*Server, string) {
	t.Helper()
	s := newTestServer(t)
	ctrl, err := s.StartControl("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartControl: %v", err)
	}
	return s, "http://" + ctrl.Addr()
}

func doJSON(t *testing.T, client *http.Client, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, url, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestControlRegisterMorphEvents(t *testing.T) {
	_, base := startTestControl(t)
	client := &http.Client{Timeout: 3 * time.Second}

	status, reg := doJSON(t, client, http.MethodPost, base+"/api/probes", map[string]any{
		"endpoint": "POST /api/avatar",
		"carrier":  "direct_url",
		"field":    "avatar_source",
		"profile":  map[string]any{"kind": "text"},
	})
	if status != http.StatusCreated {
		t.Fatalf("register status = %d: %v", status, reg)
	}
	probeID, _ := reg["id"].(string)
	probeURL, _ := reg["url"].(string)
	if probeID == "" || !strings.Contains(probeURL, "/c/"+probeID) {
		t.Fatalf("unexpected register response: %v", reg)
	}

	status, morph := doJSON(t, client, http.MethodPatch, base+"/api/probes/"+probeID, map[string]any{
		"profile": map[string]any{"kind": "png"},
	})
	if status != http.StatusOK {
		t.Fatalf("morph status = %d: %v", status, morph)
	}
	probe := morph["probe"].(map[string]any)
	profile := probe["profile"].(map[string]any)
	if profile["kind"] != "png" {
		t.Fatalf("profile kind = %v", profile["kind"])
	}

	status, disp := doJSON(t, client, http.MethodPost, base+"/api/probes/"+probeID+"/dispatched", nil)
	if status != http.StatusOK || disp["dispatched_at_ms"].(float64) <= 0 {
		t.Fatalf("dispatched response: %d %v", status, disp)
	}

	// Simulate a target fetching the canary.
	resp, err := http.Get(probeURL + ".png")
	if err != nil {
		t.Fatalf("GET canary: %v", err)
	}
	resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("content-type = %q", ct)
	}

	status, evs := doJSON(t, client, http.MethodGet, base+"/api/events?probe_id="+probeID, nil)
	if status != http.StatusOK {
		t.Fatalf("events status = %d", status)
	}
	events := evs["events"].([]any)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	first := events[0].(map[string]any)
	if first["served_kind"] != "png" || first["protocol"] != "http" {
		t.Fatalf("unexpected event: %v", first)
	}

	status, health := doJSON(t, client, http.MethodGet, base+"/healthz", nil)
	if status != http.StatusOK || health["status"] != "ok" {
		t.Fatalf("health: %d %v", status, health)
	}

	// Error paths & state endpoint.
	if st, _ := doJSON(t, client, http.MethodGet, base+"/api/probes/missing", nil); st != http.StatusNotFound {
		t.Fatalf("missing probe status = %d", st)
	}
	if st, _ := doJSON(t, client, http.MethodPost, base+"/api/probes", map[string]any{
		"id": probeID, "profile": map[string]any{"kind": "text"},
	}); st != http.StatusConflict {
		t.Fatalf("duplicate probe status = %d, want 409", st)
	}
	if st, _ := doJSON(t, client, http.MethodPatch, base+"/api/probes/"+probeID, map[string]any{}); st != http.StatusBadRequest {
		t.Fatalf("missing profile patch status = %d, want 400", st)
	}
	if st, _ := doJSON(t, client, http.MethodGet, base+"/api/events?since_ms=-5", nil); st != http.StatusBadRequest {
		t.Fatalf("negative since_ms status = %d, want 400", st)
	}
	if st, _ := doJSON(t, client, http.MethodPatch, base+"/api/probes/"+probeID, map[string]any{
		"profile": map[string]any{"kind": "exe"},
	}); st != http.StatusBadRequest {
		t.Fatalf("bad kind status = %d", st)
	}
	if st, state := doJSON(t, client, http.MethodGet, base+"/api/state", nil); st != http.StatusOK || len(state["probes"].([]any)) != 1 {
		t.Fatalf("state endpoint unexpected: %d %v", st, state)
	}
}

func TestControlRejectsNonLoopbackBind(t *testing.T) {
	s := newTestServer(t)
	if _, err := s.StartControl("0.0.0.0:0"); err == nil {
		t.Fatalf("non-loopback control bind 0.0.0.0:0 must be rejected")
	}
}

func TestControlDeliverNoRedirectFollow(t *testing.T) {
	_, base := startTestControl(t)
	client := &http.Client{Timeout: 5 * time.Second}

	var finalHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			finalHits.Add(1)
			_, _ = w.Write([]byte("final"))
		case "/echo":
			_, _ = w.Write([]byte("echo:" + r.Header.Get("X-Canary-Token")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	// Register a probe so we can verify dispatch timestamp coupling.
	_, reg := doJSON(t, client, http.MethodPost, base+"/api/probes", map[string]any{
		"endpoint": "POST /api/fetch",
		"profile":  map[string]any{"kind": "json"},
	})
	probeID := reg["id"].(string)

	status, out := doJSON(t, client, http.MethodPost, base+"/api/deliver", map[string]any{
		"concurrency": 2,
		"requests": []map[string]any{
			{"probe_id": probeID, "method": "GET", "url": target.URL + "/redir"},
			{
				"method":  "POST",
				"url":     target.URL + "/echo",
				"headers": map[string]string{"X-Canary-Token": "MOB_DELIVER"},
				"body":    `{"a":1}`,
			},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("deliver status = %d: %v", status, out)
	}
	results := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	redir := results[0].(map[string]any)
	if redir["status"].(float64) != http.StatusFound {
		t.Fatalf("redirect status = %v (redirect followed?)", redir["status"])
	}
	headers := redir["headers"].(map[string]any)
	if headers["Location"] != "/final" {
		t.Fatalf("Location header = %v", headers["Location"])
	}
	if redir["dispatched_at_ms"].(float64) <= 0 {
		t.Fatalf("probe dispatch timestamp not recorded: %v", redir["dispatched_at_ms"])
	}
	if finalHits.Load() != 0 {
		t.Fatalf("engine followed redirect %d times", finalHits.Load())
	}
	echo := results[1].(map[string]any)
	if echo["body"] != "echo:MOB_DELIVER" {
		t.Fatalf("echo body = %v", echo["body"])
	}

	// Invalid scheme is reported per-request, not as a batch failure.
	status, out = doJSON(t, client, http.MethodPost, base+"/api/deliver", map[string]any{
		"requests": []map[string]any{{"method": "GET", "url": "file:///etc/passwd"}},
	})
	if status != http.StatusOK {
		t.Fatalf("invalid scheme batch status = %d", status)
	}
	bad := out["results"].([]any)[0].(map[string]any)
	if bad["ok"] != false || !strings.Contains(bad["error"].(string), "scheme") {
		t.Fatalf("bad request result = %v", bad)
	}

	if st, _ := doJSON(t, client, http.MethodPost, base+"/api/deliver", map[string]any{"requests": []any{}}); st != http.StatusBadRequest {
		t.Fatalf("empty batch status = %d", st)
	}
}

func TestCloseIsClean(t *testing.T) {
	s := newTestServer(t)
	if _, err := s.StartDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartDNS: %v", err)
	}
	if _, err := s.StartControl("127.0.0.1:0"); err != nil {
		t.Fatalf("StartControl: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
