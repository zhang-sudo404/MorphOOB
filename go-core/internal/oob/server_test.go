package oob

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s := NewServer("")
	if _, err := s.StartHTTP("127.0.0.1:0"); err != nil {
		t.Fatalf("StartHTTP: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	return s
}

func TestRegisterHTTPCallbackAndMorph(t *testing.T) {
	s := newTestServer(t)
	rec, err := s.RegisterProbe("p1", "POST /api/avatar", "direct_url", "avatar_source", ResponseProfile{Kind: "text"})
	if err != nil {
		t.Fatalf("RegisterProbe: %v", err)
	}
	if rec.Profile.CanaryToken == "" || !strings.HasPrefix(rec.Profile.CanaryToken, "MOB_") {
		t.Fatalf("unexpected canary: %q", rec.Profile.CanaryToken)
	}
	if _, err := s.RegisterProbe("p1", "", "", "", ResponseProfile{}); err == nil {
		t.Fatalf("duplicate probe should fail")
	}
	if _, err := s.RegisterProbe("bad id!", "", "", "", ResponseProfile{}); err == nil {
		t.Fatalf("malformed probe id should fail")
	}

	url := s.ProbeURL("p1", "", false)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "python-requests/2.32")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET canary: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), rec.Profile.CanaryToken) {
		t.Fatalf("unexpected canary response: %d %q", resp.StatusCode, body)
	}
	events := s.ListEvents("p1")
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0].Protocol != "http" || events[0].Hop != 1 || events[0].UserAgent != "python-requests/2.32" {
		t.Fatalf("unexpected event: %+v", events[0])
	}

	morphed, err := s.MorphProbe("p1", ResponseProfile{Kind: "png"})
	if err != nil {
		t.Fatalf("MorphProbe: %v", err)
	}
	if morphed.Profile.CanaryToken != rec.Profile.CanaryToken {
		t.Fatalf("canary changed on morph: %q -> %q", rec.Profile.CanaryToken, morphed.Profile.CanaryToken)
	}
	if got := strings.Join(morphed.MorphHistory, ","); got != "text,png" {
		t.Fatalf("morph history = %q", got)
	}
	resp2, err := http.Get(s.ProbeURL("p1", ".png", false))
	if err != nil {
		t.Fatalf("GET morphed canary: %v", err)
	}
	pngBody, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if ct := resp2.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("content-type = %q", ct)
	}
	if len(pngBody) < 8 || string(pngBody[1:4]) != "PNG" {
		t.Fatalf("not a PNG body")
	}
	events = s.ListEvents("p1")
	if events[len(events)-1].ServedKind != "png" {
		t.Fatalf("served kind = %q", events[len(events)-1].ServedKind)
	}
	if _, err := s.MorphProbe("missing", ResponseProfile{Kind: "png"}); err == nil {
		t.Fatalf("morph on missing probe should fail")
	}
}

func TestRedirectHopTelemetry(t *testing.T) {
	s := newTestServer(t)
	rec, err := s.RegisterProbe("predir", "POST /api/fetch", "direct_url", "url", ResponseProfile{Kind: "redirect"})
	if err != nil {
		t.Fatalf("RegisterProbe: %v", err)
	}
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(s.ProbeURL("predir", "", true))
	if err != nil {
		t.Fatalf("GET redirect canary: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, s.BaseURL()+"/h2/") {
		t.Fatalf("unsafe redirect Location %q", loc)
	}
	resp2, err := client.Get(loc)
	if err != nil {
		t.Fatalf("GET hop2: %v", err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body), rec.Profile.CanaryToken) {
		t.Fatalf("hop2 body missing canary: %q", body)
	}
	events := s.ListEvents("predir")
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	if events[0].Hop != 1 || events[1].Hop != 2 {
		t.Fatalf("hops = %d,%d", events[0].Hop, events[1].Hop)
	}
	if events[1].Path != "/h2/predir" {
		t.Fatalf("hop2 path = %q", events[1].Path)
	}

	// PNG profile stays PNG on hop2 when /r/<id>.png is requested directly.
	if _, err := s.RegisterProbe("ppngredir", "POST /api/avatar", "direct_url", "avatar", ResponseProfile{Kind: "png"}); err != nil {
		t.Fatalf("RegisterProbe png: %v", err)
	}
	respPng, err := client.Get(s.ProbeURL("ppngredir", ".png", true))
	if err != nil {
		t.Fatalf("GET /r/ppngredir.png: %v", err)
	}
	respPng.Body.Close()
	locPng := respPng.Header.Get("Location")
	if !strings.HasSuffix(locPng, "/h2/ppngredir.png") {
		t.Fatalf("redirect should preserve extension, got %q", locPng)
	}
	respHop2, err := client.Get(locPng)
	if err != nil {
		t.Fatalf("GET hop2 png: %v", err)
	}
	hop2Body, _ := io.ReadAll(respHop2.Body)
	respHop2.Body.Close()
	if respHop2.Header.Get("Content-Type") != "image/png" || len(hop2Body) < 8 || string(hop2Body[1:4]) != "PNG" {
		t.Fatalf("hop2 lost png profile: ct=%q len=%d", respHop2.Header.Get("Content-Type"), len(hop2Body))
	}
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	buf = append(buf, byte(qtype>>8), byte(qtype))
	buf = append(buf, 0, 1)
	return buf
}

func dnsExchange(t *testing.T, addr string, query []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial dns: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("write dns: %v", err)
	}
	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		t.Fatalf("read dns: %v", err)
	}
	return resp[:n]
}

func TestDNSCallbackAndAnswer(t *testing.T) {
	s := newTestServer(t)
	if err := s.SetDNSAnswerIP("10.20.30.40"); err != nil {
		t.Fatalf("SetDNSAnswerIP: %v", err)
	}
	dnsAddr, err := s.StartDNS("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartDNS: %v", err)
	}
	if _, err := s.RegisterProbe("pdns", "POST /api/feed", "direct_url", "feed_url", ResponseProfile{}); err != nil {
		t.Fatalf("RegisterProbe: %v", err)
	}

	resp := dnsExchange(t, dnsAddr, buildDNSQuery(0x1234, "pdns.oob.test", 1))
	if len(resp) < 12 {
		t.Fatalf("short DNS response")
	}
	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", binary.BigEndian.Uint16(resp[6:8]))
	}
	if got := net.IP(resp[len(resp)-4:]).String(); got != "10.20.30.40" {
		t.Fatalf("DNS answer = %s", got)
	}

	respAAAA := dnsExchange(t, dnsAddr, buildDNSQuery(0x1235, "pdns.oob.test", 28))
	if binary.BigEndian.Uint16(respAAAA[6:8]) != 0 {
		t.Fatalf("AAAA ANCOUNT = %d, want 0", binary.BigEndian.Uint16(respAAAA[6:8]))
	}

	events := s.ListEvents("pdns")
	if len(events) != 2 {
		t.Fatalf("dns events = %d, want 2", len(events))
	}
	if events[0].Protocol != "dns" || events[0].QueryType != "A" || events[0].QueryName != "pdns.oob.test" {
		t.Fatalf("unexpected dns event: %+v", events[0])
	}
	if events[1].QueryType != "AAAA" {
		t.Fatalf("second query type = %q", events[1].QueryType)
	}

	// Unknown probe queries still get an answer but leave no event noise.
	_ = dnsExchange(t, dnsAddr, buildDNSQuery(0x1236, "nobody.oob.test", 1))
	if got := len(s.ListEvents("")); got != 2 {
		t.Fatalf("unknown probe created an event, total = %d", got)
	}

	// Mixed-case custom probe IDs still match case-insensitive DNS queries.
	if _, err := s.RegisterProbe("MixedCase1", "POST /api/feed", "direct_url", "url", ResponseProfile{}); err != nil {
		t.Fatalf("RegisterProbe mixed case: %v", err)
	}
	_ = dnsExchange(t, dnsAddr, buildDNSQuery(0x1237, "mixedcase1.oob.test", 1))
	if got := len(s.ListEvents("MixedCase1")); got != 1 {
		t.Fatalf("mixed-case DNS lookup missed event, got %d", got)
	}
}

func TestListEventsFiltered(t *testing.T) {
	s := newTestServer(t)
	_, _ = s.RegisterProbe("pf", "", "", "", ResponseProfile{})
	for i := 0; i < 3; i++ {
		s.addEvent(CallbackEvent{ProbeID: "pf", Protocol: "http", ReceivedAtMs: int64(100 + i)})
	}
	if got := len(s.ListEventsFiltered("pf", "http", 101, 0)); got != 2 {
		t.Fatalf("filtered = %d, want 2", got)
	}
	if got := len(s.ListEventsFiltered("pf", "", 0, 2)); got != 2 {
		t.Fatalf("limited = %d, want 2", got)
	}
	out := s.ListEventsFiltered("pf", "", 0, 2)
	if out[0].ReceivedAtMs != 101 {
		t.Fatalf("limit should keep newest events, got %d first", out[0].ReceivedAtMs)
	}
}

func TestProbeJSONShape(t *testing.T) {
	s := newTestServer(t)
	rec, _ := s.RegisterProbe("", "", "", "", ResponseProfile{Kind: "json"})
	raw, _ := json.Marshal(rec)
	if !strings.Contains(string(raw), `"kind":"json"`) {
		t.Fatalf("json shape unexpected: %s", raw)
	}
}

func TestHTTPCallbackRecordsBodyQueryAndHEAD(t *testing.T) {
	s := newTestServer(t)
	if _, err := s.RegisterProbe("pch", "POST /api/webhooks", "direct_url", "url", ResponseProfile{Kind: "png"}); err != nil {
		t.Fatalf("RegisterProbe: %v", err)
	}

	// 1. POST with JSON challenge payload and query string.
	req, err := http.NewRequest(http.MethodPost, s.BaseURL()+"/c/pch?mode=verify&ts=1", strings.NewReader(`{"type":"url_verification","challenge":"ch_9981"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST callback: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	// 2. Oversized body should be capped cleanly at maxCallbackBodyBytes.
	big := strings.Repeat("A", maxCallbackBodyBytes+512)
	resp2, err := http.Post(s.BaseURL()+"/c/pch", "text/plain", strings.NewReader(big))
	if err != nil {
		t.Fatalf("POST big callback: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()

	// 3. HEAD preflight should expose Content-Type and exact Content-Length with empty body.
	resp3, err := http.Head(s.BaseURL() + "/c/pch.png")
	if err != nil {
		t.Fatalf("HEAD callback: %v", err)
	}
	headBody, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if len(headBody) != 0 {
		t.Fatalf("HEAD returned body bytes: %d", len(headBody))
	}
	if resp3.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("HEAD Content-Type = %q", resp3.Header.Get("Content-Type"))
	}
	if resp3.ContentLength <= 0 {
		t.Fatalf("HEAD Content-Length = %d, want > 0", resp3.ContentLength)
	}

	events := s.ListEvents("pch")
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3", len(events))
	}
	if events[0].Query != "mode=verify&ts=1" {
		t.Fatalf("event[0].Query = %q", events[0].Query)
	}
	if !strings.Contains(events[0].RequestBody, `"challenge":"ch_9981"`) || events[0].RequestBodyTruncated {
		t.Fatalf("event[0] body unexpected: %+v", events[0])
	}
	if len(events[1].RequestBody) != maxCallbackBodyBytes || !events[1].RequestBodyTruncated {
		t.Fatalf("event[1] truncation unexpected: len=%d truncated=%v", len(events[1].RequestBody), events[1].RequestBodyTruncated)
	}
	if events[2].Method != http.MethodHead {
		t.Fatalf("event[2].Method = %q, want HEAD", events[2].Method)
	}
}
