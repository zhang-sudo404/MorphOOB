package oob

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
)

// ResponseProfile configures how the OOB listener answers when the target
// fetches a canary URL. The Python agents can hot-swap this profile at runtime
// (for example switching from text to a valid PNG) to pass strict validators.
type ResponseProfile struct {
	Kind           string            `json:"kind"` // text | png | jpeg | gif | svg | json | xml | rss | html | redirect
	StatusCode     int               `json:"status_code,omitempty"`
	ContentType    string            `json:"content_type,omitempty"`
	CanaryToken    string            `json:"canary_token,omitempty"`
	ExtraHeaders   map[string]string `json:"extra_headers,omitempty"`
	CustomBody     string            `json:"custom_body,omitempty"`
	RedirectTarget string            `json:"redirect_target,omitempty"`
}

const (
	MaxCustomBodyBytes = 64 * 1024
	MaxCanaryTokenLen  = 128
)

var validKinds = map[string]bool{
	"text": true, "png": true, "jpeg": true, "gif": true, "svg": true,
	"json": true, "xml": true, "rss": true, "html": true, "redirect": true,
}

func defaultContentTypeForKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "json":
		return "application/json"
	case "xml":
		return "application/xml; charset=utf-8"
	case "rss":
		return "application/rss+xml; charset=utf-8"
	case "html":
		return "text/html; charset=utf-8"
	case "svg":
		return "image/svg+xml"
	default:
		return "text/plain; charset=utf-8"
	}
}

// DefaultExtensionForKind returns the filename suffix that usually satisfies
// extension checks for the given response kind.
func DefaultExtensionForKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "png":
		return ".png"
	case "jpeg":
		return ".jpg"
	case "gif":
		return ".gif"
	case "svg":
		return ".svg"
	case "json":
		return ".json"
	case "xml":
		return ".xml"
	case "rss":
		return ".rss"
	case "html":
		return ".html"
	default:
		return ""
	}
}

// valid1x1PNG is a minimal 1x1 transparent PNG.
var valid1x1PNG, _ = base64.StdEncoding.DecodeString(
	"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
)

// valid1x1JPEG is a minimal 1x1 JPEG.
var valid1x1JPEG, _ = base64.StdEncoding.DecodeString(
	"/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAABAAEDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD3+iiigD//2Q==",
)

// valid1x1GIF is a minimal 1x1 GIF89a.
var valid1x1GIF, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

// NormalizeProfile lower-cases the kind, fills the canary token and applies
// sensible defaults for status code.
func NormalizeProfile(p ResponseProfile, canary string) ResponseProfile {
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	if p.Kind == "" {
		p.Kind = "text"
	}
	if p.CanaryToken == "" {
		p.CanaryToken = canary
	}
	if p.StatusCode == 0 {
		if p.Kind == "redirect" {
			p.StatusCode = http.StatusFound
		} else {
			p.StatusCode = http.StatusOK
		}
	}
	return p
}

var safeRedirectPathRe = regexp.MustCompile(`^/h2/[A-Za-z0-9][A-Za-z0-9_-]{0,63}(\.[A-Za-z0-9]{1,8})?$`)

// ValidateProfile rejects unsupported kinds and unsafe header values before a
// profile is registered or hot-swapped.
func ValidateProfile(p ResponseProfile) error {
	if !validKinds[p.Kind] {
		return fmt.Errorf("unsupported response kind %q (allowed: text, png, jpeg, gif, svg, json, xml, rss, html, redirect)", p.Kind)
	}
	if p.StatusCode < 100 || p.StatusCode > 599 {
		return fmt.Errorf("status_code %d out of range", p.StatusCode)
	}
	if len(p.CustomBody) > MaxCustomBodyBytes {
		return fmt.Errorf("custom_body exceeds %d bytes", MaxCustomBodyBytes)
	}
	if len(p.CanaryToken) > MaxCanaryTokenLen {
		return fmt.Errorf("canary_token exceeds %d bytes", MaxCanaryTokenLen)
	}
	if strings.ContainsAny(p.CanaryToken, "\r\n") {
		return fmt.Errorf("invalid canary_token: CR/LF not allowed")
	}
	if strings.ContainsAny(p.ContentType, "\r\n") {
		return fmt.Errorf("invalid content_type: CR/LF not allowed")
	}
	for k, v := range p.ExtraHeaders {
		if k == "" || strings.ContainsAny(k, "\r\n:") {
			return fmt.Errorf("invalid extra header name %q", k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("invalid extra header value for %q", k)
		}
	}
	if p.RedirectTarget != "" {
		if strings.ContainsAny(p.RedirectTarget, "\r\n") || !safeRedirectPathRe.MatchString(p.RedirectTarget) {
			return fmt.Errorf("redirect_target must stay on this OOB server (/h2/<probe_id>[.ext])")
		}
	}
	return nil
}

// ValidateProfileForProbe enforces that an optional RedirectTarget matches the
// exact owning probe ID so one probe cannot redirect to another probe's hop2.
func ValidateProfileForProbe(probeID string, p ResponseProfile) error {
	if err := ValidateProfile(p); err != nil {
		return err
	}
	if p.RedirectTarget != "" {
		targetBase := strings.TrimPrefix(p.RedirectTarget, "/h2/")
		if dot := strings.IndexByte(targetBase, '.'); dot > 0 {
			targetBase = targetBase[:dot]
		}
		if targetBase != probeID {
			return fmt.Errorf("redirect_target %q must target owning probe %q (/h2/%s)", p.RedirectTarget, probeID, probeID)
		}
	}
	return nil
}

// Render builds the HTTP status, Content-Type, headers and body for a profile.
// Redirects are strictly confined to this server's own /h2/<probe_id> endpoint
// so the engine never points a target at a third-party or internal address.
func Render(p ResponseProfile, baseURL string, probeID string) (status int, contentType string, headers map[string]string, body []byte) {
	headers = make(map[string]string, len(p.ExtraHeaders)+3)
	for k, v := range p.ExtraHeaders {
		headers[k] = v
	}
	headers["X-MorphOOB-Canary"] = p.CanaryToken
	headers["Cache-Control"] = "no-store"
	headers["Server"] = "MorphOOB"

	status = p.StatusCode
	if status == 0 {
		status = http.StatusOK
	}

	if p.CustomBody != "" && p.Kind != "png" && p.Kind != "jpeg" && p.Kind != "gif" && p.Kind != "redirect" {
		ct := p.ContentType
		if ct == "" {
			ct = defaultContentTypeForKind(p.Kind)
		}
		return status, ct, headers, []byte(p.CustomBody)
	}

	switch p.Kind {
	case "png":
		ct := p.ContentType
		if ct == "" {
			ct = "image/png"
		}
		return status, ct, headers, valid1x1PNG

	case "jpeg":
		ct := p.ContentType
		if ct == "" {
			ct = "image/jpeg"
		}
		return status, ct, headers, valid1x1JPEG

	case "gif":
		ct := p.ContentType
		if ct == "" {
			ct = "image/gif"
		}
		return status, ct, headers, valid1x1GIF

	case "svg":
		ct := p.ContentType
		if ct == "" {
			ct = "image/svg+xml"
		}
		escapedToken := html.EscapeString(p.CanaryToken)
		svg := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><title>%s</title><rect width="16" height="16" fill="#2563eb"/></svg>`, escapedToken)
		return status, ct, headers, []byte(svg)

	case "json":
		ct := p.ContentType
		if ct == "" {
			ct = "application/json"
		}
		raw, _ := json.Marshal(map[string]any{
			"status": "ok",
			"source": "morphoob",
			"title":  "MorphOOB Canary " + p.CanaryToken,
			"canary": p.CanaryToken,
			"items": []map[string]string{
				{"id": probeID, "name": "canary-item-" + p.CanaryToken},
			},
		})
		// JSON is safe to return even when status is an error code.
		return status, ct, headers, raw

	case "xml", "rss":
		ct := p.ContentType
		if ct == "" {
			if p.Kind == "rss" {
				ct = "application/rss+xml; charset=utf-8"
			} else {
				ct = "application/xml; charset=utf-8"
			}
		}
		escapedToken := html.EscapeString(p.CanaryToken)
		escapedBase := html.EscapeString(baseURL)
		xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>MorphOOB Feed %s</title><link>%s</link><description>Authorized egress verification canary</description><item><title>Entry %s</title></item></channel></rss>`, escapedToken, escapedBase, escapedToken)
		return status, ct, headers, []byte(xml)

	case "html":
		ct := p.ContentType
		if ct == "" {
			ct = "text/html; charset=utf-8"
		}
		escapedToken := html.EscapeString(p.CanaryToken)
		htmlDoc := fmt.Sprintf(`<!doctype html><html><head><title>MorphOOB %s</title><meta property="og:title" content="Canary %s"/></head><body><p>Authorized canary %s</p></body></html>`, escapedToken, escapedToken, escapedToken)
		return status, ct, headers, []byte(htmlDoc)

	case "redirect":
		if status < 300 || status >= 400 {
			status = http.StatusFound
		}
		loc := strings.TrimRight(baseURL, "/") + "/h2/" + probeID
		if p.RedirectTarget != "" && safeRedirectPathRe.MatchString(p.RedirectTarget) {
			targetBase := strings.TrimPrefix(p.RedirectTarget, "/h2/")
			if dot := strings.IndexByte(targetBase, '.'); dot > 0 {
				targetBase = targetBase[:dot]
			}
			if targetBase == probeID {
				loc = strings.TrimRight(baseURL, "/") + p.RedirectTarget
			}
		}
		headers["Location"] = loc
		return status, "text/plain; charset=utf-8", headers, []byte("redirecting to " + loc)

	default:
		ct := p.ContentType
		if ct == "" {
			ct = "text/plain; charset=utf-8"
		}
		return status, ct, headers, []byte("morphoob-canary:" + p.CanaryToken)
	}
}
