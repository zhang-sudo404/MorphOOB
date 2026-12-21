package oob

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRenderBinaryAndTextKinds(t *testing.T) {
	base := "http://127.0.0.1:9999"
	canary := "MOB_TEST1234"

	cases := []struct {
		kind     string
		ct       string
		prefix   []byte
		contains string
	}{
		{kind: "png", ct: "image/png", prefix: []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}},
		{kind: "jpeg", ct: "image/jpeg", prefix: []byte{0xff, 0xd8, 0xff}},
		{kind: "gif", ct: "image/gif", prefix: []byte("GIF89a")},
		{kind: "svg", ct: "image/svg+xml", contains: canary},
		{kind: "json", ct: "application/json", contains: canary},
		{kind: "xml", ct: "application/xml", contains: canary},
		{kind: "rss", ct: "application/rss+xml", contains: canary},
		{kind: "html", ct: "text/html", contains: canary},
		{kind: "text", ct: "text/plain", contains: canary},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			p := NormalizeProfile(ResponseProfile{Kind: tc.kind}, canary)
			if err := ValidateProfile(p); err != nil {
				t.Fatalf("ValidateProfile: %v", err)
			}
			status, ct, headers, body := Render(p, base, "p1")
			if status != http.StatusOK {
				t.Fatalf("status = %d", status)
			}
			if !strings.HasPrefix(ct, tc.ct) {
				t.Fatalf("content-type = %q, want prefix %q", ct, tc.ct)
			}
			if tc.prefix != nil && !bytes.HasPrefix(body, tc.prefix) {
				t.Fatalf("body prefix mismatch: %x", body[:min(len(body), 8)])
			}
			if tc.contains != "" && !strings.Contains(string(body), tc.contains) {
				t.Fatalf("body %q does not contain %q", string(body), tc.contains)
			}
			if headers["X-MorphOOB-Canary"] != canary {
				t.Fatalf("canary header = %q", headers["X-MorphOOB-Canary"])
			}
		})
	}
}

func TestRenderJSONIsValid(t *testing.T) {
	p := NormalizeProfile(ResponseProfile{Kind: "json"}, "MOB_JSON")
	_, _, _, body := Render(p, "http://x", "p9")
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("json body invalid: %v", err)
	}
	if decoded["canary"] != "MOB_JSON" {
		t.Fatalf("canary field = %v", decoded["canary"])
	}
}

func TestRenderRedirectStaysOnSameServer(t *testing.T) {
	p := NormalizeProfile(ResponseProfile{Kind: "redirect"}, "MOB_R")
	status, _, headers, _ := Render(p, "http://127.0.0.1:9091/", "p1")
	if status != http.StatusFound {
		t.Fatalf("status = %d", status)
	}
	if headers["Location"] != "http://127.0.0.1:9091/h2/p1" {
		t.Fatalf("Location = %q", headers["Location"])
	}

	p.StatusCode = http.StatusTemporaryRedirect
	status, _, headers, _ = Render(p, "http://127.0.0.1:9091", "p1")
	if status != http.StatusTemporaryRedirect || headers["Location"] != "http://127.0.0.1:9091/h2/p1" {
		t.Fatalf("unexpected redirect render: %d %q", status, headers["Location"])
	}
}

func TestRenderCustomBody(t *testing.T) {
	p := NormalizeProfile(ResponseProfile{Kind: "json", CustomBody: `{"ok":true}`}, "MOB_C")
	_, ct, _, body := Render(p, "http://x", "p1")
	if string(body) != `{"ok":true}` {
		t.Fatalf("custom body not used: %q", body)
	}
	if ct != "application/json" {
		t.Fatalf("custom json body content-type = %q, want application/json", ct)
	}
	// Binary kinds ignore custom body.
	p = NormalizeProfile(ResponseProfile{Kind: "png", CustomBody: "not-a-png"}, "MOB_C")
	_, _, _, body = Render(p, "http://x", "p1")
	if !bytes.HasPrefix(body, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("png custom body should be ignored")
	}
}

func TestValidateProfileRejectsUnsafeValues(t *testing.T) {
	bad := []ResponseProfile{
		{Kind: "exe", StatusCode: 200},
		{Kind: "text", StatusCode: 200, ExtraHeaders: map[string]string{"X-Test": "a\r\nInjected: 1"}},
		{Kind: "text", StatusCode: 200, ContentType: "text/plain\r\nX-Injected: 1"},
		{Kind: "text", StatusCode: 200, CanaryToken: "MOB_BAD\r\nX-Injected: 1"},
		{Kind: "redirect", StatusCode: 302, RedirectTarget: "http://169.254.169.254/"},
		{Kind: "redirect", StatusCode: 302, RedirectTarget: "/h2/../../etc/passwd"},
		{Kind: "redirect", StatusCode: 302, RedirectTarget: "/h2/p1\r\nX-Test: 1"},
	}
	for i, p := range bad {
		if err := ValidateProfile(p); err == nil {
			t.Fatalf("case %d should have been rejected", i)
		}
	}
	if err := ValidateProfileForProbe("p1", ResponseProfile{Kind: "redirect", StatusCode: 302, RedirectTarget: "/h2/p2"}); err == nil {
		t.Fatalf("cross-probe redirect_target should have been rejected")
	}
	if err := ValidateProfileForProbe("p1", ResponseProfile{Kind: "redirect", StatusCode: 302, RedirectTarget: "/h2/p1.png"}); err != nil {
		t.Fatalf("valid same-probe redirect_target rejected: %v", err)
	}
	if err := ValidateProfile(NormalizeProfile(ResponseProfile{Kind: "text"}, "ok")); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
}

func TestRenderEscapesXMLAndHTML(t *testing.T) {
	p := NormalizeProfile(ResponseProfile{Kind: "svg"}, `MOB_<tag>&"x"`)
	_, _, _, body := Render(p, "http://127.0.0.1:9091/?a=1&b=2", "p1")
	if strings.Contains(string(body), "<tag>") {
		t.Fatalf("unescaped token in svg: %s", body)
	}
}
