package redu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Version is this client's version, sent in its User-Agent.
const Version = "0.1.0"

// DefaultBaseURL is where the API is when neither WithBaseURL nor REDU_API_BASE says otherwise.
const DefaultBaseURL = "https://console.redu.cloud"

// The defaults of the options.
const (
	// DefaultRequestTimeout: one HTTP request. redu holds a sandbox request up to about 40 s before it answers
	// 202, and this leaves room for that.
	DefaultRequestTimeout = 120 * time.Second
	// DefaultPollInterval: between reads of a request that answered 202.
	DefaultPollInterval = 5 * time.Second
	// DefaultMaxRateLimitRetries: how many times a 429 rate_limited is sent again after its Retry-After.
	DefaultMaxRateLimitRetries = 2
)

// maxRetryAfter is the longest Retry-After the client waits out by itself; a longer one is returned.
const maxRetryAfter = 60 * time.Second

// maxBody bounds what the client reads of one answer.
const maxBody = 32 << 20

// TokenSource hands a bearer token to each request: a signed-in session's access token expires, so a
// function can return a fresh one.
type TokenSource func(ctx context.Context) (string, error)

// Option configures a Client.
type Option func(*config) error

type config struct {
	apiKey              string
	apiKeySet           bool
	token               TokenSource
	baseURL             string
	httpClient          *http.Client
	requestTimeout      time.Duration
	pollInterval        time.Duration
	maxRateLimitRetries int
	userAgent           string
}

// WithAPIKey sets the API key, sent as "Authorization: Bearer <key>". A key reaches sandboxes only when it was
// granted sandbox:* or the route's own sandbox:<action>: a full-access "*" key does not include them (403
// insufficient_scope). Without WithAPIKey or a token, the client reads REDU_API_KEY.
func WithAPIKey(key string) Option {
	return func(c *config) error {
		if key == "" {
			return errors.New("redu: WithAPIKey needs a non-empty key")
		}
		c.apiKey, c.apiKeySet = key, true
		return nil
	}
}

// WithToken sets a signed-in session's access token, sent as "Authorization: Bearer <token>".
func WithToken(token string) Option {
	return func(c *config) error {
		if token == "" {
			return errors.New("redu: WithToken needs a non-empty token")
		}
		c.token = func(context.Context) (string, error) { return token, nil }
		return nil
	}
}

// WithTokenSource sets a function that hands a fresh session token to each request.
func WithTokenSource(ts TokenSource) Option {
	return func(c *config) error {
		if ts == nil {
			return errors.New("redu: WithTokenSource needs a function")
		}
		c.token = ts
		return nil
	}
}

// WithBaseURL sets where the API is. Default: REDU_API_BASE from the environment, else DefaultBaseURL.
func WithBaseURL(u string) Option {
	return func(c *config) error {
		c.baseURL = u
		return nil
	}
}

// WithHTTPClient sets the http.Client to send requests with. Default: a new http.Client with no timeout of its
// own (each request is bounded by WithRequestTimeout).
func WithHTTPClient(h *http.Client) Option {
	return func(c *config) error {
		if h == nil {
			return errors.New("redu: WithHTTPClient needs a client")
		}
		c.httpClient = h
		return nil
	}
}

// WithRequestTimeout sets how long one HTTP request may take before it is cut. Default 120 s; 0 means no limit
// beyond the call's context.
func WithRequestTimeout(d time.Duration) Option {
	return func(c *config) error {
		if d < 0 {
			return errors.New("redu: the request timeout cannot be negative")
		}
		c.requestTimeout = d
		return nil
	}
}

// WithPollInterval sets how often a request that answered 202 is read again. Default 5 s.
func WithPollInterval(d time.Duration) Option {
	return func(c *config) error {
		if d < 0 {
			return errors.New("redu: the poll interval cannot be negative")
		}
		c.pollInterval = d
		return nil
	}
}

// WithMaxRateLimitRetries sets how many times a request refused by redu's rate limits (429 rate_limited) is sent
// again after its Retry-After. Safe for every route: the limits answer before any route runs. Default 2.
func WithMaxRateLimitRetries(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return errors.New("redu: the rate limit retries cannot be negative")
		}
		c.maxRateLimitRetries = n
		return nil
	}
}

// WithUserAgent sets the User-Agent. Default "redu-sandbox-sdk-go/<Version>".
func WithUserAgent(ua string) Option {
	return func(c *config) error {
		c.userAgent = ua
		return nil
	}
}

// Client is a client for the redu.cloud API. It is safe for concurrent use.
type Client struct {
	// Sandboxes is every /v1/sandboxes route.
	Sandboxes *SandboxService
	t         *transport
}

// NewClient makes a client. It needs a credential: WithAPIKey, WithToken or WithTokenSource, else the
// REDU_API_KEY environment variable. Give an API key or a token, not both.
func NewClient(opts ...Option) (*Client, error) {
	c := &config{
		requestTimeout:      DefaultRequestTimeout,
		pollInterval:        DefaultPollInterval,
		maxRateLimitRetries: DefaultMaxRateLimitRetries,
	}
	for _, o := range opts {
		if err := o(c); err != nil {
			return nil, err
		}
	}
	if c.apiKeySet && c.token != nil {
		return nil, errors.New("redu: give an API key or a token, not both")
	}
	if !c.apiKeySet && c.token == nil {
		if k := os.Getenv("REDU_API_KEY"); k != "" {
			c.apiKey, c.apiKeySet = k, true
		} else {
			return nil, errors.New("redu: no credential: use WithAPIKey or WithToken, or set REDU_API_KEY")
		}
	}
	if c.baseURL == "" {
		c.baseURL = os.Getenv("REDU_API_BASE")
	}
	if c.baseURL == "" {
		c.baseURL = DefaultBaseURL
	}
	c.baseURL = strings.TrimRight(c.baseURL, "/")
	if !strings.HasPrefix(c.baseURL, "http://") && !strings.HasPrefix(c.baseURL, "https://") {
		return nil, fmt.Errorf("redu: the base URL must start with http:// or https://, got %q", c.baseURL)
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{}
	}
	if c.userAgent == "" {
		c.userAgent = "redu-sandbox-sdk-go/" + Version
	}
	t := &transport{c: c}
	return &Client{Sandboxes: &SandboxService{t: t}, t: t}, nil
}

// BaseURL is the base URL this client calls, without a trailing slash.
func (c *Client) BaseURL() string { return c.t.c.baseURL }

// Capabilities reads GET /v1/capabilities: what the API offers this caller (its scopes, and which features
// are on for it).
func (c *Client) Capabilities(ctx context.Context) (map[string]any, error) {
	a, err := c.t.request(ctx, http.MethodGet, "/v1/capabilities", nil, nil)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if len(a.body) > 0 {
		if json.Unmarshal(a.body, &out) != nil {
			return nil, unexpected(a, http.MethodGet, "/v1/capabilities", "the capabilities")
		}
	}
	return out, nil
}

// SandboxesEnabled tells whether sandboxes are on for this caller, from the sandboxes block of
// GET /v1/capabilities. For an API key it says whether the key's account is admitted; the key still needs a
// sandbox scope.
func (c *Client) SandboxesEnabled(ctx context.Context) (bool, error) {
	caps, err := c.Capabilities(ctx)
	if err != nil {
		return false, err
	}
	s, ok := caps["sandboxes"].(map[string]any)
	if !ok {
		return false, nil
	}
	on, _ := s["enabled"].(bool)
	return on, nil
}

// transport sends requests and turns answers into values or *Error.
type transport struct {
	c *config
}

type answer struct {
	status int
	body   []byte
	header http.Header
}

func (t *transport) authHeader(ctx context.Context) (string, error) {
	if t.c.apiKeySet {
		// The API reads an API key from "Authorization: Bearer <64 hex>" (and from x-api-key).
		return "Bearer " + t.c.apiKey, nil
	}
	tok, err := t.c.token(ctx)
	if err != nil {
		return "", fmt.Errorf("redu: the token source failed: %w", err)
	}
	if tok == "" {
		return "", errors.New("redu: the token source returned no token")
	}
	return "Bearer " + tok, nil
}

// payload is what a request sends: JSON (Content-Type application/json), or a file's bytes as they are
// (application/octet-stream). A zero payload sends no body. rawAnswer hands a 2xx answer's bytes back as they
// are, instead of checking that they are JSON.
type payload struct {
	data        []byte
	contentType string
	rawAnswer   bool
}

func jsonPayload(body any) (payload, error) {
	if body == nil {
		return payload{}, nil
	}
	b, err := json.Marshal(body)
	if err != nil {
		return payload{}, fmt.Errorf("redu: the request body cannot be encoded: %w", err)
	}
	return payload{data: b, contentType: "application/json"}, nil
}

// once is one HTTP exchange: the 2xx answer, or an *Error (Status 0 when no answer came back).
func (t *transport) once(ctx context.Context, method, path string, p payload, headers map[string]string) (*answer, error) {
	if err := ctx.Err(); err != nil {
		return nil, canceledError(err, method, path)
	}
	var rd io.Reader
	if p.contentType != "" {
		rd = bytes.NewReader(p.data)
	}
	auth, err := t.authHeader(ctx)
	if err != nil {
		return nil, err
	}
	rctx, cancel := ctx, context.CancelFunc(func() {})
	if t.c.requestTimeout > 0 {
		rctx, cancel = context.WithTimeout(ctx, t.c.requestTimeout)
	}
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, method, t.c.baseURL+path, rd)
	if err != nil {
		return nil, fmt.Errorf("redu: the request cannot be made: %w", err)
	}
	if p.rawAnswer {
		req.Header.Set("Accept", "application/octet-stream, application/json")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set("User-Agent", t.c.userAgent)
	req.Header.Set("Authorization", auth)
	if p.contentType != "" {
		req.Header.Set("Content-Type", p.contentType)
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Idempotency-Key") {
			// Kept under its lower-case name, which Go's own header lookups do not find. net/http's Transport
			// counts a request that carries "Idempotency-Key" as safe to replay, and sends it again by itself
			// when a kept-alive connection breaks after the request was written (Request.isReplayable). A
			// create's key does not make that safe: redu stores a create's answer only once it has answered,
			// so a second create sent while the first one runs makes a second
			// sandbox. Exec repeats a command itself, under its key, when it means to. HTTP/1.1 sends a name
			// as it is set and HTTP/2 lower-cases every name, so redu reads the key either way.
			req.Header["idempotency-key"] = []string{v}
			continue
		}
		req.Header.Set(k, v)
	}
	res, err := t.c.httpClient.Do(req)
	var data []byte
	if err == nil {
		data, err = io.ReadAll(io.LimitReader(res.Body, maxBody))
		res.Body.Close()
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, canceledError(ctx.Err(), method, path)
		}
		msg := "The connection to redu failed before an answer came back."
		if rctx.Err() != nil {
			msg = fmt.Sprintf("No answer from redu within %s.", t.c.requestTimeout.Round(time.Millisecond))
		}
		return nil, &Error{Status: 0, Code: CodeNetworkError, Message: msg, Method: method, Path: path, Err: err}
	}
	if res.StatusCode >= 400 {
		return nil, errorFromAnswer(res.StatusCode, data, res.Header, method, path)
	}
	if !p.rawAnswer && len(bytes.TrimSpace(data)) > 0 && !json.Valid(data) {
		return nil, &Error{
			Status: res.StatusCode, Code: CodeUnexpectedAnswer, Method: method, Path: path,
			Message: fmt.Sprintf("redu answered HTTP %d with a body that is not JSON.", res.StatusCode),
		}
	}
	return &answer{status: res.StatusCode, body: data, header: res.Header}, nil
}

// request is once, sent again after a 429 rate_limited for up to maxRateLimitRetries times. redu's rate limits
// answer before any route runs (the API mounts them ahead of the routes), so nothing was done and the same
// request, with the same Idempotency-Key, is safe to send again. A 429 with any other code (sandbox_busy is the
// sandbox service's) is not a rate limit and is returned.
func (t *transport) request(ctx context.Context, method, path string, body any, headers map[string]string) (*answer, error) {
	p, err := jsonPayload(body)
	if err != nil {
		return nil, err
	}
	return t.send(ctx, method, path, p, headers)
}

// send is request with any payload: a JSON body, or a file's bytes.
func (t *transport) send(ctx context.Context, method, path string, p payload, headers map[string]string) (*answer, error) {
	for attempt := 0; ; attempt++ {
		a, err := t.once(ctx, method, path, p, headers)
		if err == nil {
			return a, nil
		}
		e, ok := AsError(err)
		if !ok || e.Status != 429 || e.Code != "rate_limited" || attempt >= t.c.maxRateLimitRetries {
			return nil, err
		}
		wait := t.c.pollInterval
		if e.HasRetryAfter {
			wait = e.RetryAfter
		}
		if wait > maxRetryAfter {
			return nil, err
		}
		if serr := sleep(ctx, wait); serr != nil {
			return nil, canceledError(serr, method, path)
		}
	}
}

func canceledError(cause error, method, path string) *Error {
	return &Error{
		Status: 0, Code: CodeCanceled, Method: method, Path: path, Err: cause,
		Message: "The call's context ended before the call finished.",
	}
}

// sleep waits d, or until ctx ends (its error).
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func unexpected(a *answer, method, path, what string) *Error {
	e := &Error{
		Status: a.status, Code: CodeUnexpectedAnswer, Method: method, Path: path,
		Message: fmt.Sprintf("redu answered HTTP %d to %s with a body this client does not recognise.", a.status, what),
	}
	if b := bytes.TrimSpace(a.body); len(b) > 0 && json.Valid(b) {
		e.Details = append(json.RawMessage(nil), b...)
	}
	return e
}
