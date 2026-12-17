package netutil

import (
	"context"
	"encoding/json"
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
	defaultSystemLookupTimeout = 2500 * time.Millisecond
	defaultSystemCacheTTL      = 60 * time.Second
	minDoHCacheTTL             = 60 * time.Second
	maxDoHCacheTTL             = 15 * time.Minute
	defaultDoHCacheTTL         = 5 * time.Minute
)

type cacheEntry struct {
	ip        string
	expiresAt time.Time
}

type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// ResilientResolver resolves IPv4 addresses via the system resolver first and
// falls back to IP-addressed DNS-over-HTTPS (DoH) endpoints for public FQDNs.
type ResilientResolver struct {
	mu           sync.RWMutex
	cache        map[string]cacheEntry
	sysLookupIP  func(ctx context.Context, network, host string) ([]net.IP, error)
	dohClient    *http.Client
	dohEndpoints []string
	nowFn        func() time.Time
}

var defaultResolver = NewResilientResolver()

// NewResilientResolver constructs a ResilientResolver with system DNS + DoH fallback.
func NewResilientResolver() *ResilientResolver {
	baseDialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &ResilientResolver{
		cache: make(map[string]cacheEntry),
		sysLookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, network, host)
		},
		// Dedicated transport without ResilientDialContext to prevent recursion.
		dohClient: &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         baseDialer.DialContext,
				TLSHandshakeTimeout: 3 * time.Second,
			},
		},
		dohEndpoints: []string{
			"https://8.8.8.8/resolve?name=%s&type=A",
			"https://1.1.1.1/dns-query?name=%s&type=A",
		},
		nowFn: time.Now,
	}
}

// IsPublicHostname reports whether host looks like a public FQDN suitable for DoH fallback.
// IP literals, localhost, single-label Docker service names, and internal suffixes return false.
func IsPublicHostname(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || net.ParseIP(h) != nil || h == "localhost" {
		return false
	}
	if !strings.Contains(h, ".") {
		return false
	}
	for _, suffix := range []string{".local", ".internal", ".lan", ".home", ".arpa", ".docker", ".localhost"} {
		if strings.HasSuffix(h, suffix) {
			return false
		}
	}
	return true
}

// ResolveIPv4 resolves host to an IPv4 string, falling back to DoH for public hostnames.
func (r *ResilientResolver) ResolveIPv4(ctx context.Context, host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return "", fmt.Errorf("hostname kosong")
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), nil
	}

	now := r.now()
	r.mu.RLock()
	if entry, ok := r.cache[h]; ok && now.Before(entry.expiresAt) {
		r.mu.RUnlock()
		return entry.ip, nil
	}
	r.mu.RUnlock()

	lookupCtx, cancel := context.WithTimeout(ctx, defaultSystemLookupTimeout)
	defer cancel()
	ips, sysErr := r.sysLookupIP(lookupCtx, "ip4", h)
	if sysErr == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				resolved := v4.String()
				r.putCache(h, resolved, defaultSystemCacheTTL)
				return resolved, nil
			}
		}
		sysErr = fmt.Errorf("system resolver returned no IPv4 for %s", h)
	}

	if !IsPublicHostname(h) {
		return "", sysErr
	}

	var dohErrs []string
	escaped := url.QueryEscape(h)
	for _, ep := range r.dohEndpoints {
		targetURL := fmt.Sprintf(ep, escaped)
		ip, ttl, err := r.queryDoH(ctx, targetURL)
		if err == nil {
			r.putCache(h, ip, ttl)
			return ip, nil
		}
		dohErrs = append(dohErrs, err.Error())
	}

	return "", fmt.Errorf("dns resolve %s failed (system: %v; doh: %s)", h, sysErr, strings.Join(dohErrs, "; "))
}

func (r *ResilientResolver) queryDoH(ctx context.Context, targetURL string) (string, time.Duration, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := r.dohClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("doh HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", 0, err
	}

	var parsed dohJSONResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, fmt.Errorf("invalid doh json: %w", err)
	}
	if parsed.Status != 0 {
		return "", 0, fmt.Errorf("doh status %d", parsed.Status)
	}

	for _, ans := range parsed.Answer {
		if ans.Type == 5 {
			continue
		}
		if ans.Type == 1 {
			if ip := net.ParseIP(strings.TrimSpace(ans.Data)); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					ttl := clampDoHTTL(time.Duration(ans.TTL) * time.Second)
					return v4.String(), ttl, nil
				}
			}
		}
	}
	return "", 0, fmt.Errorf("doh returned no IPv4 A record")
}

func clampDoHTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return defaultDoHCacheTTL
	}
	if ttl < minDoHCacheTTL {
		return minDoHCacheTTL
	}
	if ttl > maxDoHCacheTTL {
		return maxDoHCacheTTL
	}
	return ttl
}

func (r *ResilientResolver) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (r *ResilientResolver) putCache(host, ip string, ttl time.Duration) {
	r.mu.Lock()
	r.cache[host] = cacheEntry{
		ip:        ip,
		expiresAt: r.now().Add(ttl),
	}
	r.mu.Unlock()
}

// DialContext returns a net.Dialer-compatible DialContext function that resolves
// public hostnames to IPv4 using ResilientResolver (system DNS + DoH fallback).
func DialContext(baseDialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return defaultResolver.DialContext(baseDialer)
}

// DialContext binds this resolver to baseDialer for resilient IPv4 dialing.
func (r *ResilientResolver) DialContext(baseDialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if baseDialer == nil {
		baseDialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return baseDialer.DialContext(ctx, network, addr)
		}
		if !IsPublicHostname(host) {
			return baseDialer.DialContext(ctx, network, addr)
		}
		ip, err := r.ResolveIPv4(ctx, host)
		if err != nil {
			return nil, err
		}
		return baseDialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
	}
}

// NewResilientHTTPTransport returns an HTTP transport using ResilientDialContext.
func NewResilientHTTPTransport(dialTimeout time.Duration) *http.Transport {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           DialContext(dialer),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          20,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// NewResilientHTTPClient creates an *http.Client backed by NewResilientHTTPTransport.
func NewResilientHTTPClient(timeout, dialTimeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: NewResilientHTTPTransport(dialTimeout),
	}
}
