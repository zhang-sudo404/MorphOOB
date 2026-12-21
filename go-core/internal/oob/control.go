package oob

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Version is the engine semantic version.
const Version = "0.1.0"

// ControlServer is the loopback JSON API used by the Python agents.
type ControlServer struct {
	oob     *Server
	httpSrv *http.Server
	ln      net.Listener
	addr    string
}

// Addr returns the bound control API address.
func (c *ControlServer) Addr() string { return c.addr }

// Close shuts down the control API.
func (c *ControlServer) Close(ctx context.Context) error {
	if c.httpSrv == nil {
		return nil
	}
	return c.httpSrv.Shutdown(ctx)
}

func isLoopbackBindAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func startControl(oob *Server, addr string) (*ControlServer, error) {
	if !isLoopbackBindAddr(addr) {
		return nil, fmt.Errorf("control API must bind to a loopback address (got %q)", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ctrl := &ControlServer{oob: oob, ln: ln, addr: ln.Addr().String()}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", ctrl.handleHealth)
	mux.HandleFunc("POST /api/probes", ctrl.handleRegister)
	mux.HandleFunc("GET /api/probes", ctrl.handleListProbes)
	mux.HandleFunc("GET /api/probes/{id}", ctrl.handleGetProbe)
	mux.HandleFunc("PATCH /api/probes/{id}", ctrl.handleMorph)
	mux.HandleFunc("POST /api/probes/{id}/dispatched", ctrl.handleDispatched)
	mux.HandleFunc("GET /api/events", ctrl.handleEvents)
	mux.HandleFunc("POST /api/deliver", ctrl.handleDeliver)
	mux.HandleFunc("GET /api/state", ctrl.handleState)

	ctrl.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = ctrl.httpSrv.Serve(ln)
	}()
	return ctrl, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (c *ControlServer) probeResponse(rec *ProbeRecord) map[string]any {
	return map[string]any{
		"id":           rec.ID,
		"probe":        rec,
		"url":          c.oob.ProbeURL(rec.ID, "", false),
		"redirect_url": c.oob.ProbeURL(rec.ID, "", true),
	}
}

func (c *ControlServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	probeCount, eventCount := c.oob.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "morphoobd",
		"version":        Version,
		"base_url":       c.oob.BaseURL(),
		"http_listen":    c.oob.HTTPAddr(),
		"dns_listen":     c.oob.DNSAddr(),
		"control_listen": c.addr,
		"probe_count":    probeCount,
		"event_count":    eventCount,
	})
}

type registerRequest struct {
	ID       string           `json:"id,omitempty"`
	Endpoint string           `json:"endpoint,omitempty"`
	Carrier  string           `json:"carrier,omitempty"`
	Field    string           `json:"field,omitempty"`
	Profile  *ResponseProfile `json:"profile,omitempty"`
}

func (c *ControlServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	profile := ResponseProfile{}
	if req.Profile != nil {
		profile = *req.Profile
	}
	rec, err := c.oob.RegisterProbe(req.ID, req.Endpoint, req.Carrier, req.Field, profile)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrProbeExists) || strings.Contains(err.Error(), "already exists") {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	resp := c.probeResponse(rec)
	writeJSON(w, http.StatusCreated, resp)
}

func (c *ControlServer) handleListProbes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"probes": c.oob.ListProbes()})
}

func (c *ControlServer) handleGetProbe(w http.ResponseWriter, r *http.Request) {
	rec, ok := c.oob.GetProbe(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "probe not found")
		return
	}
	writeJSON(w, http.StatusOK, c.probeResponse(rec))
}

type morphRequest struct {
	Profile *ResponseProfile `json:"profile"`
}

func (c *ControlServer) handleMorph(w http.ResponseWriter, r *http.Request) {
	var req morphRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.Profile == nil {
		writeError(w, http.StatusBadRequest, "missing profile")
		return
	}
	rec, err := c.oob.MorphProbe(r.PathValue("id"), *req.Profile)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrProbeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c.probeResponse(rec))
}

func (c *ControlServer) handleDispatched(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ts, ok := c.oob.MarkDispatched(id)
	if !ok {
		writeError(w, http.StatusNotFound, "probe not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "dispatched_at_ms": ts})
}

func (c *ControlServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var sinceMS int64
	if raw := q.Get("since_ms"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "since_ms must be a non-negative integer")
			return
		}
		sinceMS = v
	}
	limit := 1000
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a non-negative integer")
			return
		}
		limit = v
	}
	events := c.oob.ListEventsFiltered(q.Get("probe_id"), q.Get("protocol"), sinceMS, limit)
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "count": len(events)})
}

func (c *ControlServer) handleDeliver(w http.ResponseWriter, r *http.Request) {
	var req DeliveryRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	resp, err := c.oob.Deliver(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *ControlServer) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"base_url": c.oob.BaseURL(),
		"probes":   c.oob.ListProbes(),
		"events":   c.oob.ListEvents(""),
	})
}

func (c *ControlServer) String() string {
	return fmt.Sprintf("morphoob control %s", c.addr)
}
