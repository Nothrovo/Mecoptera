package netutil

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsPublicHostname(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"", false},
		{"127.0.0.1", false},
		{"202.10.43.170", false},
		{"::1", false},
		{"localhost", false},
		{"LOCALHOST.", false},
		{"postgres", false},
		{"diptera-v3-gotenberg", false},
		{"host.docker.internal", false},
		{"printer.local", false},
		{"mail.lan", false},
		{"box.home", false},
		{"1.100.20.10.in-addr.arpa", false},
		{"svc.docker", false},
		{"app.localhost", false},
		{"mail.infoguard.id", true},
		{"api.telegram.org", true},
		{"sheets.googleapis.com", true},
		{"mail.infoguard.id.", true},
	}
	for _, tc := range cases {
		if got := IsPublicHostname(tc.host); got != tc.want {
			t.Errorf("IsPublicHostname(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestResolveIPv4_DoHFallbackCNAMEAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if got := r.Header.Get("Accept"); got != "application/dns-json" {
			t.Errorf("Accept header = %q, want application/dns-json", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Status": 0,
			"Answer": []map[string]any{
				{"name": "mail.infoguard.id.", "type": 5, "TTL": 14400, "data": "infoguard.id."},
				{"name": "infoguard.id.", "type": 1, "TTL": 14400, "data": "202.10.43.170"},
			},
		})
	}))
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	res := &ResilientResolver{
		cache: make(map[string]cacheEntry),
		sysLookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
			return nil, errors.New("dial tcp: lookup mail.infoguard.id: i/o timeout")
		},
		dohClient:    srv.Client(),
		dohEndpoints: []string{srv.URL + "/resolve?name=%s&type=A"},
		nowFn:        func() time.Time { return now },
	}

	ip1, err := res.ResolveIPv4(context.Background(), "mail.infoguard.id")
	if err != nil {
		t.Fatalf("first ResolveIPv4 failed: %v", err)
	}
	if ip1 != "202.10.43.170" {
		t.Fatalf("ip1 = %q, want 202.10.43.170", ip1)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits after first resolve = %d, want 1", hits.Load())
	}

	// Second call within clamped max TTL (15m) should use cache without calling DoH again.
	now = now.Add(5 * time.Minute)
	ip2, err := res.ResolveIPv4(context.Background(), "mail.infoguard.id")
	if err != nil {
		t.Fatalf("cached ResolveIPv4 failed: %v", err)
	}
	if ip2 != "202.10.43.170" {
		t.Fatalf("ip2 = %q, want 202.10.43.170", ip2)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits after cached resolve = %d, want 1", hits.Load())
	}

	// After 16 minutes (> maxDoHCacheTTL 15m), cache expires and queries DoH again.
	now = now.Add(11 * time.Minute)
	if _, err := res.ResolveIPv4(context.Background(), "mail.infoguard.id"); err != nil {
		t.Fatalf("expired ResolveIPv4 failed: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits after TTL expiry = %d, want 2", hits.Load())
	}
}

func TestResolveIPv4_SecondaryDoHFallback(t *testing.T) {
	primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer primary.Close()

	secondary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Status": 0,
			"Answer": []map[string]any{
				{"name": "api.telegram.org", "type": 1, "TTL": 120, "data": "149.154.167.220"},
			},
		})
	}))
	defer secondary.Close()

	// Both httptest servers share httptest's root CA or need separate clients; accept either cert via secondary TLS transport or test via HTTP server.
	res := &ResilientResolver{
		cache: make(map[string]cacheEntry),
		sysLookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
			return nil, errors.New("i/o timeout")
		},
		dohClient: &http.Client{Timeout: 2 * time.Second, Transport: secondary.Client().Transport},
		dohEndpoints: []string{
			"http://127.0.0.1:1/fail?name=%s&type=A",
			secondary.URL + "/dns-query?name=%s&type=A",
		},
	}
	_ = primary // keep primary referenced if needed, connection refused on port 1 already simulates primary error cleanly

	ip, err := res.ResolveIPv4(context.Background(), "api.telegram.org")
	if err != nil {
		t.Fatalf("ResolveIPv4 secondary fallback failed: %v", err)
	}
	if ip != "149.154.167.220" {
		t.Fatalf("ip = %q, want 149.154.167.220", ip)
	}
}

func TestResolveIPv4_InternalHostNeverHitsDoH(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := &ResilientResolver{
		cache: make(map[string]cacheEntry),
		sysLookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
			return nil, errors.New("no such host")
		},
		dohClient:    srv.Client(),
		dohEndpoints: []string{srv.URL + "/resolve?name=%s&type=A"},
	}

	for _, internal := range []string{"postgres", "host.docker.internal", "db.local"} {
		if _, err := res.ResolveIPv4(context.Background(), internal); err == nil {
			t.Fatalf("expected error for internal host %q, got nil", internal)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("DoH endpoint hit %d times for internal hosts, want 0", hits.Load())
	}
}
