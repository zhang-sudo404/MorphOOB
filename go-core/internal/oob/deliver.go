package oob

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxDeliverRequests = 64
	maxDeliveryWorkers = 16
	minTimeoutMS       = 500
	defaultTimeoutMS   = 8000
	maxTimeoutMS       = 30000
	maxResponseBody    = 256 * 1024
)

// DeliverySpec is one outbound request to send from the engine.
type DeliverySpec struct {
	ProbeID     string            `json:"probe_id,omitempty"`
	Method      string            `json:"method,omitempty"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	TimeoutMS   int               `json:"timeout_ms,omitempty"`
	InsecureTLS bool              `json:"insecure_tls,omitempty"`
}

// DeliveryRequest is the batch payload accepted by POST /api/deliver.
type DeliveryRequest struct {
	Requests    []DeliverySpec `json:"requests"`
	Concurrency int            `json:"concurrency,omitempty"`
}

// DeliveryResult captures the target's response (never following redirects).
type DeliveryResult struct {
	Index          int               `json:"index"`
	ProbeID        string            `json:"probe_id,omitempty"`
	OK             bool              `json:"ok"`
	Status         int               `json:"status"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	BodyTruncated  bool              `json:"body_truncated,omitempty"`
	Error          string            `json:"error,omitempty"`
	ElapsedMS      int64             `json:"elapsed_ms"`
	DispatchedAtMS int64             `json:"dispatched_at_ms"`
}

// DeliveryResponse is returned by POST /api/deliver.
type DeliveryResponse struct {
	Results []DeliveryResult `json:"results"`
}

func newDeliveryClient(insecure bool) *http.Client {
	tr := &http.Transport{
		// Never inherit environment proxies: delivery must go straight to the
		// target supplied by the caller.
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // explicit opt-in for lab targets
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 0,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Capture the 3xx response instead of following it.
			return http.ErrUseLastResponse
		},
	}
}

func validateDeliverySpec(spec DeliverySpec) (string, error) {
	u, err := url.Parse(strings.TrimSpace(spec.URL))
	if err != nil {
		return "", fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported url scheme %q (http/https only)", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("url has no host")
	}
	return u.String(), nil
}

// Deliver executes a batch of outbound requests with bounded concurrency.
// Each request is measured from the moment immediately before it is sent.
func (s *Server) Deliver(parent context.Context, req DeliveryRequest) (*DeliveryResponse, error) {
	if len(req.Requests) == 0 {
		return nil, fmt.Errorf("requests must not be empty")
	}
	if len(req.Requests) > maxDeliverRequests {
		return nil, fmt.Errorf("too many requests in one batch (max %d)", maxDeliverRequests)
	}
	workers := req.Concurrency
	if workers <= 0 {
		workers = 4
	}
	if workers > maxDeliveryWorkers {
		workers = maxDeliveryWorkers
	}

	clients := map[bool]*http.Client{
		false: newDeliveryClient(false),
		true:  newDeliveryClient(true),
	}
	results := make([]DeliveryResult, len(req.Requests))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, spec := range req.Requests {
		wg.Add(1)
		go func(i int, spec DeliverySpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = s.deliverOne(parent, clients[spec.InsecureTLS], i, spec)
		}(i, spec)
	}
	wg.Wait()
	for _, c := range clients {
		c.CloseIdleConnections()
	}
	return &DeliveryResponse{Results: results}, nil
}

func (s *Server) deliverOne(parent context.Context, client *http.Client, index int, spec DeliverySpec) DeliveryResult {
	res := DeliveryResult{Index: index, ProbeID: spec.ProbeID}
	targetURL, err := validateDeliverySpec(spec)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeoutMS := spec.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = defaultTimeoutMS
	}
	if timeoutMS < minTimeoutMS {
		timeoutMS = minTimeoutMS
	}
	if timeoutMS > maxTimeoutMS {
		timeoutMS = maxTimeoutMS
	}

	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = bytes.NewReader([]byte(spec.Body))
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	for k, v := range spec.Headers {
		if strings.EqualFold(k, "Host") {
			httpReq.Host = v
			continue
		}
		httpReq.Header.Set(k, v)
	}

	if spec.ProbeID != "" {
		if ts, ok := s.MarkDispatched(spec.ProbeID); ok {
			res.DispatchedAtMS = ts
		}
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		res.ElapsedMS = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	res.ElapsedMS = time.Since(start).Milliseconds()
	res.OK = true
	res.Status = resp.StatusCode
	res.Headers = make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		res.Headers[k] = strings.Join(vals, ", ")
	}
	if len(raw) > maxResponseBody {
		raw = raw[:maxResponseBody]
		res.BodyTruncated = true
	}
	res.Body = string(raw)
	if readErr != nil {
		res.OK = false
		res.Error = "read response body: " + readErr.Error()
	}
	return res
}
