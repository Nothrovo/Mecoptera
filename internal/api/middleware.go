package api

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		gz, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return gz
	},
}

// SecurityHeadersWithConfig attaches baseline security headers to every HTTP response while allowing same-origin PDF iframe previews.
func SecurityHeadersWithConfig(cookieSecure bool) func(http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; frame-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'self'; connect-src 'self'; frame-ancestors 'self'"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", csp)
			h.Set("X-Frame-Options", "SAMEORIGIN")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			if cookieSecure || r.TLS != nil {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// SecurityHeaders attaches baseline security headers with default non-TLS settings.
func SecurityHeaders(next http.Handler) http.Handler {
	return SecurityHeadersWithConfig(false)(next)
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	decided     bool
	compress    bool
}

func shouldSkipCompression(status int, contentType string) bool {
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status < 200) {
		return true
	}
	ct := strings.ToLower(contentType)
	if ct == "" {
		return false
	}
	for _, skip := range []string{
		"text/event-stream",
		"application/pdf",
		"application/zip",
		"application/gzip",
		"application/vnd.openxmlformats-officedocument.",
		"image/png",
		"image/jpeg",
		"image/webp",
		"image/gif",
	} {
		if strings.Contains(ct, skip) {
			return true
		}
	}
	return false
}

func (g *gzipResponseWriter) decide(status int) {
	if g.decided {
		return
	}
	g.decided = true
	if g.Header().Get("Content-Encoding") != "" || shouldSkipCompression(status, g.Header().Get("Content-Type")) {
		g.compress = false
		return
	}
	g.compress = true
	g.Header().Add("Vary", "Accept-Encoding")
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Del("Content-Length")
	gz, _ := gzipWriterPool.Get().(*gzip.Writer)
	if gz == nil {
		var err error
		gz, err = gzip.NewWriterLevel(g.ResponseWriter, gzip.BestSpeed)
		if err != nil {
			g.compress = false
			g.Header().Del("Content-Encoding")
			return
		}
	} else {
		gz.Reset(g.ResponseWriter)
	}
	g.gz = gz
}

func (g *gzipResponseWriter) WriteHeader(status int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	g.decide(status)
	g.ResponseWriter.WriteHeader(status)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.wroteHeader {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(b))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.compress && g.gz != nil {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

func (g *gzipResponseWriter) Flush() {
	if g.compress && g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Close() {
	if g.compress && g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
	}
}

var _ io.Writer = (*gzipResponseWriter)(nil)

// Gzip compresses eligible HTTP responses lazily while bypassing SSE streams, 204/304, and pre-compressed binaries.
func Gzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") || strings.HasPrefix(r.URL.Path, "/api/v3/events") {
			next.ServeHTTP(w, r)
			return
		}

		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.Close()
		next.ServeHTTP(gw, r)
	})
}
