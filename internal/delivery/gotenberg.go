package delivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	gotenbergHTTPTimeout = 120 * time.Second
	pdfCacheTTL          = 5 * time.Minute
	pdfCacheMaxEntries   = 10
)

type cachedPDFEntry struct {
	data      []byte
	createdAt time.Time
}

type inflightPDFCall struct {
	done chan struct{}
	data []byte
	err  error
}

var (
	pdfCacheMu      sync.Mutex
	pdfCacheMap     = map[string]cachedPDFEntry{}
	pdfInflightMap  = map[string]*inflightPDFCall{}
)

// GotenbergClient converts HTML reports into print-ready A4 PDFs via Gotenberg Chromium API.
type GotenbergClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewGotenbergClient initializes a Gotenberg HTTP client.
func NewGotenbergClient(baseURL string) *GotenbergClient {
	return &GotenbergClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: &http.Client{Timeout: gotenbergHTTPTimeout},
	}
}

func buildPDFCacheKey(baseURL string, bundle PDFRenderBundle) string {
	h := sha256.New()
	h.Write([]byte(baseURL))
	h.Write([]byte{0})
	h.Write([]byte(bundle.IndexHTML))
	h.Write([]byte{0})
	h.Write([]byte(bundle.HeaderHTML))
	h.Write([]byte{0})
	h.Write([]byte(bundle.FooterHTML))
	return hex.EncodeToString(h.Sum(nil))
}

func getCachedPDF(key string) ([]byte, bool) {
	pdfCacheMu.Lock()
	defer pdfCacheMu.Unlock()
	now := time.Now()
	for k, e := range pdfCacheMap {
		if now.Sub(e.createdAt) > pdfCacheTTL {
			delete(pdfCacheMap, k)
		}
	}
	e, ok := pdfCacheMap[key]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(e.data))
	copy(cp, e.data)
	return cp, true
}

func putCachedPDF(key string, data []byte) {
	if len(data) == 0 {
		return
	}
	pdfCacheMu.Lock()
	defer pdfCacheMu.Unlock()
	now := time.Now()
	for k, e := range pdfCacheMap {
		if now.Sub(e.createdAt) > pdfCacheTTL {
			delete(pdfCacheMap, k)
		}
	}
	for len(pdfCacheMap) >= pdfCacheMaxEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, e := range pdfCacheMap {
			if oldestKey == "" || e.createdAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = e.createdAt
			}
		}
		if oldestKey != "" {
			delete(pdfCacheMap, oldestKey)
		} else {
			break
		}
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	pdfCacheMap[key] = cachedPDFEntry{data: cp, createdAt: now}
}

// ConvertHTML sends index.html to POST /forms/chromium/convert/html and returns raw PDF bytes.
// In sandboxMode, if Gotenberg is unreachable it cleanly falls back to a simulated PDF stub.
func (g *GotenbergClient) ConvertHTML(ctx context.Context, htmlDoc string, sandboxMode bool) ([]byte, bool, error) {
	return g.ConvertHTMLBundle(ctx, PDFRenderBundle{IndexHTML: htmlDoc}, sandboxMode)
}

// ConvertHTMLBundle sends index.html along with optional header.html and footer.html
// to POST /forms/chromium/convert/html matching n8n's exact Gotenberg 8 parameters,
// using singleflight deduplication and a short-lived in-memory PDF cache so repeated or
// concurrent renders (e.g., pdf_gotenberg + email_smtp, or preview + download) hit Chromium only once.
func (g *GotenbergClient) ConvertHTMLBundle(ctx context.Context, bundle PDFRenderBundle, sandboxMode bool) ([]byte, bool, error) {
	if g.baseURL == "" {
		if sandboxMode {
			return []byte("%PDF-1.4\n%diptera-v3-sandbox\n"), true, nil
		}
		return nil, false, fmt.Errorf("gotenberg baseURL is empty")
	}

	cacheKey := buildPDFCacheKey(g.baseURL, bundle)
	if !sandboxMode {
		if cached, ok := getCachedPDF(cacheKey); ok {
			return cached, false, nil
		}
	}

	pdfCacheMu.Lock()
	if !sandboxMode {
		if call, active := pdfInflightMap[cacheKey]; active {
			pdfCacheMu.Unlock()
			select {
			case <-call.done:
				if call.err != nil {
					return nil, false, call.err
				}
				cp := make([]byte, len(call.data))
				copy(cp, call.data)
				return cp, false, nil
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
		}
	}
	call := &inflightPDFCall{done: make(chan struct{})}
	if !sandboxMode {
		pdfInflightMap[cacheKey] = call
	}
	pdfCacheMu.Unlock()

	raw, sim, err := g.executeConvertHTMLBundle(ctx, bundle, sandboxMode)
	if !sandboxMode {
		if err == nil && len(raw) > 0 {
			putCachedPDF(cacheKey, raw)
		}
		call.data = raw
		call.err = err
		pdfCacheMu.Lock()
		delete(pdfInflightMap, cacheKey)
		pdfCacheMu.Unlock()
		close(call.done)
	}
	return raw, sim, err
}

func (g *GotenbergClient) executeConvertHTMLBundle(ctx context.Context, bundle PDFRenderBundle, sandboxMode bool) ([]byte, bool, error) {

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	addFile := func(filename, content string) error {
		fw, err := mw.CreateFormFile("files", filename)
		if err != nil {
			return err
		}
		_, err = fw.Write([]byte(content))
		return err
	}

	if err := addFile("index.html", bundle.IndexHTML); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(bundle.HeaderHTML) != "" {
		if err := addFile("header.html", bundle.HeaderHTML); err != nil {
			return nil, false, err
		}
	}
	if strings.TrimSpace(bundle.FooterHTML) != "" {
		if err := addFile("footer.html", bundle.FooterHTML); err != nil {
			return nil, false, err
		}
	}

	fields := map[string]string{
		"paperWidth":           "8.27",
		"paperHeight":          "11.69",
		"marginTop":            "33mm",
		"marginBottom":         "25mm",
		"marginLeft":           "20mm",
		"marginRight":          "20mm",
		"printBackground":      "true",
		"emulatedMediaType":    "print",
		"skipNetworkIdleEvent": "true",
		"waitDelay":            "0s",
	}
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if err := mw.Close(); err != nil {
		return nil, false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.baseURL+"/forms/chromium/convert/html", &body)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := g.httpClient.Do(req)
	if err != nil {
		if sandboxMode {
			return []byte("%PDF-1.4\n%diptera-v3-sandbox\n"), true, nil
		}
		return nil, false, fmt.Errorf("gotenberg request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 25*1024*1024))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if sandboxMode {
			return []byte("%PDF-1.4\n%diptera-v3-sandbox\n"), true, nil
		}
		return nil, false, fmt.Errorf("gotenberg HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if !bytes.HasPrefix(raw, []byte("%PDF-")) {
		return nil, false, fmt.Errorf("gotenberg returned invalid PDF signature")
	}
	return raw, false, nil
}
