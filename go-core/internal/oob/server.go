package oob

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProbeRecord tracks a registered canary probe and its current dynamic responder.
type ProbeRecord struct {
	ID             string          `json:"id"`
	Endpoint       string          `json:"endpoint,omitempty"`
	Carrier        string          `json:"carrier,omitempty"`
	Field          string          `json:"field,omitempty"`
	Profile        ResponseProfile `json:"profile"`
	CreatedAtMs    int64           `json:"created_at_ms"`
	DispatchedAtMs int64           `json:"dispatched_at_ms,omitempty"`
	Dispatches     int             `json:"dispatches"`
	MorphHistory   []string        `json:"morph_history,omitempty"`
}

// CallbackEvent captures rich telemetry for every inbound HTTP or DNS callback.
type CallbackEvent struct {
	EventID              string            `json:"event_id"`
	ProbeID              string            `json:"probe_id"`
	Protocol             string            `json:"protocol"` // "http" | "dns"
	Method               string            `json:"method,omitempty"`
	Path                 string            `json:"path,omitempty"`
	Query                string            `json:"query,omitempty"`
	Host                 string            `json:"host,omitempty"`
	QueryName            string            `json:"query_name,omitempty"`
	QueryType            string            `json:"query_type,omitempty"`
	RemoteIP             string            `json:"remote_ip"`
	UserAgent            string            `json:"user_agent,omitempty"`
	Headers              map[string]string `json:"headers,omitempty"`
	RequestBody          string            `json:"request_body,omitempty"`
	RequestBodyTruncated bool              `json:"request_body_truncated,omitempty"`
	Hop                  int               `json:"hop"` // 1 = initial hit, 2 = followed safe /r -> /h2 redirect
	ServedKind           string            `json:"served_kind,omitempty"`
	ReceivedAtMs         int64             `json:"received_at_ms"`
	LatencyMs            int64             `json:"latency_ms"`
}

// ErrProbeNotFound is returned when a probe ID does not exist.
var ErrProbeNotFound = errors.New("probe not found")

// ErrProbeExists is returned when registering a duplicate probe ID.
var ErrProbeExists = errors.New("probe already exists")

const (
	maxStoredEvents      = 10000
	maxCallbackBodyBytes = 4096
)

// Server hosts the dynamic HTTP callback listener, a pure-stdlib UDP DNS
// observer, and (via ControlServer) a loopback control API.
type Server struct {
	mu           sync.RWMutex
	baseURL      string
	probes       map[string]*ProbeRecord
	probeByLower map[string]string
	events       []CallbackEvent
	eventSeq     uint64
	httpAddr     string
	dnsAddr      string
	dnsAnswer    net.IP
	httpSrv      *http.Server
	httpLn       net.Listener
	dnsConn      net.PacketConn
	dnsDone      chan struct{}
	controlSrv   *ControlServer
}

var probeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// NewServer creates a new Server. baseURL may be empty when the HTTP listener
// will choose its own address on StartHTTP.
func NewServer(baseURL string) *Server {
	return &Server{
		baseURL:      strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		probes:       make(map[string]*ProbeRecord),
		probeByLower: make(map[string]string),
		events:       make([]CallbackEvent, 0, 64),
		dnsAnswer:    net.ParseIP("127.0.0.1").To4(),
	}
}

// Stats returns the current number of probes and stored events in O(1).
func (s *Server) Stats() (probeCount int, eventCount int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.probes), len(s.events)
}

// BaseURL returns the advertised HTTP base URL of the OOB listener.
func (s *Server) BaseURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.baseURL
}

// SetBaseURL overrides the advertised base URL (useful behind Docker or NAT).
func (s *Server) SetBaseURL(u string) {
	s.mu.Lock()
	s.baseURL = strings.TrimRight(strings.TrimSpace(u), "/")
	s.mu.Unlock()
}

// HTTPAddr returns the bound OOB HTTP listener address.
func (s *Server) HTTPAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.httpAddr
}

// DNSAddr returns the bound UDP DNS listener address ("" when DNS is disabled).
func (s *Server) DNSAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dnsAddr
}

// SetDNSAnswerIP configures the A record returned for DNS probe queries.
func (s *Server) SetDNSAnswerIP(ip string) error {
	parsed := net.ParseIP(strings.TrimSpace(ip)).To4()
	if parsed == nil {
		return fmt.Errorf("dns-answer %q is not a valid IPv4 address", ip)
	}
	s.mu.Lock()
	s.dnsAnswer = parsed
	s.mu.Unlock()
	return nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func copyProfile(p ResponseProfile) ResponseProfile {
	out := p
	out.ExtraHeaders = make(map[string]string, len(p.ExtraHeaders))
	for k, v := range p.ExtraHeaders {
		out.ExtraHeaders[k] = v
	}
	return out
}

func copyProbe(rec *ProbeRecord) *ProbeRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Profile = copyProfile(rec.Profile)
	cp.MorphHistory = append([]string(nil), rec.MorphHistory...)
	return &cp
}

// RegisterProbe creates a new probe entry and returns its record.
// An empty ID is generated; a duplicate or malformed ID is rejected.
func (s *Server) RegisterProbe(id, endpoint, carrier, field string, profile ResponseProfile) (*ProbeRecord, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = "p" + randomHex(5)
	}
	if !probeIDPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid probe id %q (allowed: letters, digits, _ and -, max 64 chars)", id)
	}
	canary := "MOB_" + strings.ToUpper(randomHex(4))
	prof := NormalizeProfile(profile, canary)
	if err := ValidateProfileForProbe(id, prof); err != nil {
		return nil, err
	}

	rec := &ProbeRecord{
		ID:           id,
		Endpoint:     endpoint,
		Carrier:      carrier,
		Field:        field,
		Profile:      prof,
		CreatedAtMs:  time.Now().UnixMilli(),
		MorphHistory: []string{prof.Kind},
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	lowID := strings.ToLower(id)
	if _, exists := s.probes[id]; exists {
		return nil, fmt.Errorf("%w: %s", ErrProbeExists, id)
	}
	if _, exists := s.probeByLower[lowID]; exists {
		return nil, fmt.Errorf("%w (case-insensitive collision): %s", ErrProbeExists, id)
	}
	s.probes[id] = rec
	s.probeByLower[lowID] = id
	return copyProbe(rec), nil
}

// MorphProbe updates an existing probe's dynamic OOB response profile at runtime.
func (s *Server) MorphProbe(id string, profile ResponseProfile) (*ProbeRecord, error) {
	prof := NormalizeProfile(profile, "")
	if err := ValidateProfileForProbe(id, prof); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.probes[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrProbeNotFound, id)
	}
	if prof.CanaryToken == "" {
		prof.CanaryToken = rec.Profile.CanaryToken
	}
	rec.Profile = prof
	rec.MorphHistory = append(rec.MorphHistory, prof.Kind)
	return copyProbe(rec), nil
}

// MarkDispatched records the exact dispatch timestamp for latency correlation.
// It returns the timestamp and whether the probe exists.
func (s *Server) MarkDispatched(id string) (int64, bool) {
	now := time.Now().UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.probes[id]
	if !ok {
		return 0, false
	}
	rec.DispatchedAtMs = now
	rec.Dispatches++
	return now, true
}

// GetProbe fetches a copy of a registered probe.
func (s *Server) GetProbe(id string) (*ProbeRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.probes[id]
	if !ok {
		return nil, false
	}
	return copyProbe(rec), true
}

// ListProbes returns copies of all registered probes in insertion order
// (sorted by creation time, then ID for determinism).
func (s *Server) ListProbes() []ProbeRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ProbeRecord, 0, len(s.probes))
	for _, rec := range s.probes {
		out = append(out, *copyProbe(rec))
	}
	// Small maps: simple insertion sort keeps dependencies at zero.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j-1], out[j]
			if a.CreatedAtMs < b.CreatedAtMs || (a.CreatedAtMs == b.CreatedAtMs && a.ID <= b.ID) {
				break
			}
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// ProbeURL constructs a callback URL for a probe with an optional filename suffix (e.g. ".png").
func (s *Server) ProbeURL(id string, suffix string, redirectMode bool) string {
	base := s.BaseURL()
	prefix := "/c/"
	if redirectMode {
		prefix = "/r/"
	}
	cleanSuffix := strings.TrimSpace(suffix)
	if cleanSuffix != "" && !strings.HasPrefix(cleanSuffix, ".") {
		cleanSuffix = "." + cleanSuffix
	}
	return base + prefix + url.PathEscape(id) + cleanSuffix
}

// ListEvents returns all recorded callback events, optionally filtered by probeID.
func (s *Server) ListEvents(probeID string) []CallbackEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CallbackEvent, 0, len(s.events))
	for _, ev := range s.events {
		if probeID == "" || ev.ProbeID == probeID {
			out = append(out, ev)
		}
	}
	return out
}

// ListEventsFiltered returns events matching all provided filters. Empty
// values disable the corresponding filter. The most recent `limit` events are
// returned when limit > 0.
func (s *Server) ListEventsFiltered(probeID, protocol string, sinceMS int64, limit int) []CallbackEvent {
	s.mu.RLock()
	out := make([]CallbackEvent, 0, len(s.events))
	for _, ev := range s.events {
		if probeID != "" && ev.ProbeID != probeID {
			continue
		}
		if protocol != "" && ev.Protocol != protocol {
			continue
		}
		if sinceMS > 0 && ev.ReceivedAtMs < sinceMS {
			continue
		}
		out = append(out, ev)
	}
	s.mu.RUnlock()
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func (s *Server) addEvent(ev CallbackEvent) {
	s.mu.Lock()
	s.eventSeq++
	ev.EventID = fmt.Sprintf("ev_%06d_%s", s.eventSeq, randomHex(3))
	s.events = append(s.events, ev)
	if len(s.events) > maxStoredEvents {
		drop := len(s.events) - maxStoredEvents
		copy(s.events, s.events[drop:])
		s.events = s.events[:maxStoredEvents]
	}
	s.mu.Unlock()
}

// StartHTTP starts the dynamic HTTP callback server on addr (e.g. "127.0.0.1:9091" or "127.0.0.1:0").
func (s *Server) StartHTTP(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	boundAddr := ln.Addr().String()
	s.mu.Lock()
	s.httpLn = ln
	s.httpAddr = boundAddr
	if s.baseURL == "" {
		s.baseURL = "http://" + boundAddr
	}
	s.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 5 * time.Second,
	}
	srv := s.httpSrv
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return boundAddr, nil
}

// StartDNS starts a minimal RFC-1035 UDP DNS observer on addr (e.g. "127.0.0.1:5354").
// Queries whose leftmost label matches a registered probe ID are recorded and
// answered with the configured IPv4 address.
func (s *Server) StartDNS(addr string) (string, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return "", err
	}
	boundAddr := pc.LocalAddr().String()
	s.mu.Lock()
	s.dnsConn = pc
	s.dnsAddr = boundAddr
	s.dnsDone = make(chan struct{})
	done := s.dnsDone
	s.mu.Unlock()

	go s.serveDNS(pc, done)
	return boundAddr, nil
}

// StartControl starts the loopback control API and attaches it to the server.
func (s *Server) StartControl(addr string) (*ControlServer, error) {
	ctrl, err := startControl(s, addr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.controlSrv = ctrl
	s.mu.Unlock()
	return ctrl, nil
}

// Close shuts down the HTTP, DNS and control listeners gracefully.
func (s *Server) Close(ctx context.Context) error {
	var firstErr error
	s.mu.Lock()
	httpSrv := s.httpSrv
	dnsConn := s.dnsConn
	dnsDone := s.dnsDone
	ctrl := s.controlSrv
	s.mu.Unlock()

	if ctrl != nil {
		if err := ctrl.Close(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}
	if httpSrv != nil {
		if err := httpSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}
	if dnsConn != nil {
		_ = dnsConn.Close()
		if dnsDone != nil {
			<-dnsDone
		}
	}
	return firstErr
}

// extractProbeFromPath parses /c/<id>[.ext], /r/<id>[.ext], or /h2/<id>[.ext].
func extractProbeFromPath(p string) (probeID string, ext string, routeKind string, hop int) {
	clean := path.Clean("/" + p)
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	if len(parts) < 2 {
		return "", "", "", 1
	}
	prefix := parts[0]
	rawID := parts[1]
	if dot := strings.IndexByte(rawID, '.'); dot > 0 {
		ext = rawID[dot:]
		rawID = rawID[:dot]
	}
	switch prefix {
	case "c":
		return rawID, ext, "canary", 1
	case "r":
		return rawID, ext, "redirect", 1
	case "h2":
		return rawID, ext, "hop2", 2
	default:
		return "", "", "", 1
	}
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	probeID, ext, routeKind, hop := extractProbeFromPath(r.URL.Path)
	if probeID == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("morphoob-listener-ready"))
		return
	}

	nowMs := time.Now().UnixMilli()
	s.mu.RLock()
	rec, exists := s.probes[probeID]
	var prof ResponseProfile
	var dispatchedAt int64
	base := s.baseURL
	if exists {
		prof = rec.Profile
		dispatchedAt = rec.DispatchedAtMs
		if dispatchedAt == 0 {
			dispatchedAt = rec.CreatedAtMs
		}
	} else {
		prof = NormalizeProfile(ResponseProfile{Kind: "text"}, "UNREGISTERED")
		dispatchedAt = nowMs
	}
	s.mu.RUnlock()
	prof = copyProfile(prof)

	// Route /r/<id>[.ext] always triggers the safe same-server redirect to /h2/<id>[.ext].
	if routeKind == "redirect" {
		prof.Kind = "redirect"
		prof.StatusCode = http.StatusFound
		if ext != "" && safeRedirectPathRe.MatchString("/h2/"+probeID+ext) {
			prof.RedirectTarget = "/h2/" + probeID + ext
		} else {
			prof.RedirectTarget = ""
		}
	} else if routeKind == "hop2" && prof.Kind == "redirect" {
		// On hop 2, return a clean text canary body instead of looping.
		prof.Kind = "text"
		prof.StatusCode = http.StatusOK
		prof.RedirectTarget = ""
	}
	prof = NormalizeProfile(prof, prof.CanaryToken)

	status, ct, hdrs, body := Render(prof, base, probeID)

	remoteIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteIP = host
	}
	flatHeaders := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		flatHeaders[k] = strings.Join(vals, ", ")
	}

	latency := nowMs - dispatchedAt
	if latency < 0 {
		latency = 0
	}

	var reqBody string
	var reqBodyTruncated bool
	if exists && r.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, maxCallbackBodyBytes+1))
		_ = r.Body.Close()
		if len(raw) > maxCallbackBodyBytes {
			reqBodyTruncated = true
			raw = raw[:maxCallbackBodyBytes]
		}
		if len(raw) > 0 {
			reqBody = string(raw)
		}
	}

	ev := CallbackEvent{
		ProbeID:              probeID,
		Protocol:             "http",
		Method:               r.Method,
		Path:                 r.URL.Path,
		Query:                r.URL.RawQuery,
		Host:                 r.Host,
		RemoteIP:             remoteIP,
		UserAgent:            r.UserAgent(),
		Headers:              flatHeaders,
		RequestBody:          reqBody,
		RequestBodyTruncated: reqBodyTruncated,
		Hop:                  hop,
		ServedKind:           prof.Kind,
		ReceivedAtMs:         nowMs,
		LatencyMs:            latency,
	}
	if exists {
		s.addEvent(ev)
	}

	for k, v := range hdrs {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// dnsQuestion is the parsed first question of a DNS request.
type dnsQuestion struct {
	Name   string
	QType  uint16
	QClass uint16
	End    int
}

func parseDNSQuestion(pkt []byte) (dnsQuestion, bool) {
	var q dnsQuestion
	if len(pkt) < 12 {
		return q, false
	}
	qdcount := binary.BigEndian.Uint16(pkt[4:6])
	if qdcount < 1 {
		return q, false
	}
	idx := 12
	var labels []string
	for {
		if idx >= len(pkt) {
			return q, false
		}
		l := int(pkt[idx])
		idx++
		if l == 0 {
			break
		}
		if l > 63 || idx+l > len(pkt) {
			return q, false
		}
		labels = append(labels, string(pkt[idx:idx+l]))
		idx += l
		if len(labels) > 64 {
			return q, false
		}
	}
	if len(labels) == 0 || idx+4 > len(pkt) {
		return q, false
	}
	q.Name = strings.Join(labels, ".")
	q.QType = binary.BigEndian.Uint16(pkt[idx : idx+2])
	q.QClass = binary.BigEndian.Uint16(pkt[idx+2 : idx+4])
	q.End = idx + 4
	return q, true
}

func dnsTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

// buildDNSResponse echoes the question, sets QR/AA/RA and appends an A answer
// when answerIP is non-nil.
func buildDNSResponse(req []byte, q dnsQuestion, answerIP net.IP) []byte {
	if q.End <= 0 || q.End > len(req) {
		return nil
	}
	resp := make([]byte, 0, q.End+16)
	resp = append(resp, req[:q.End]...)
	// QR=1, AA=1, preserve RD; RA=1, no error; echo single parsed question.
	resp[2] = 0x80 | 0x04 | (req[2] & 0x01)
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(resp[6:8], 0) // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	if answerIP != nil {
		resp = append(resp,
			0xc0, 0x0c, // pointer to question name at offset 12
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, 0x1e, // TTL 30s
			0x00, 0x04, // RDLENGTH
		)
		resp = append(resp, answerIP.To4()...)
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT
	}
	return resp
}

func (s *Server) serveDNS(pc net.PacketConn, done chan struct{}) {
	defer close(done)
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		q, ok := parseDNSQuestion(pkt)
		if !ok {
			continue
		}
		qname := strings.ToLower(strings.TrimSuffix(q.Name, "."))

		// Match the leftmost label against registered probes (e.g. p12345.oob.local).
		labels := strings.Split(qname, ".")
		probeID := ""
		if len(labels) > 0 {
			probeID = labels[0]
		}
		nowMs := time.Now().UnixMilli()
		s.mu.RLock()
		canonicalID := probeID
		if mapped, ok := s.probeByLower[probeID]; ok {
			canonicalID = mapped
		}
		rec, exists := s.probes[canonicalID]
		dispatchedAt := nowMs
		if exists {
			if rec.DispatchedAtMs > 0 {
				dispatchedAt = rec.DispatchedAtMs
			} else {
				dispatchedAt = rec.CreatedAtMs
			}
		}
		answerIP := s.dnsAnswer
		s.mu.RUnlock()

		remoteIP := addr.String()
		if host, _, err := net.SplitHostPort(remoteIP); err == nil {
			remoteIP = host
		}

		if exists {
			latency := nowMs - dispatchedAt
			if latency < 0 {
				latency = 0
			}
			s.addEvent(CallbackEvent{
				ProbeID:      canonicalID,
				Protocol:     "dns",
				QueryName:    q.Name,
				QueryType:    dnsTypeName(q.QType),
				RemoteIP:     remoteIP,
				Hop:          1,
				ReceivedAtMs: nowMs,
				LatencyMs:    latency,
			})
		}

		var useIP net.IP
		if q.QClass == 1 && q.QType == 1 {
			useIP = answerIP
		}
		if resp := buildDNSResponse(pkt, q, useIP); len(resp) > 0 {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}
