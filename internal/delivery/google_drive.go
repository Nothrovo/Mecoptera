package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/netutil"
)

var googleURLPathIDRe = regexp.MustCompile(`(?i)/(?:folders|spreadsheets/d|document/d|file/d|presentation/d|d)/([A-Za-z0-9_-]{8,})`)

// ExtractGoogleID extracts the raw Drive folder, file, or Sheets spreadsheet ID
// from either a pasted Google URL or an already-raw ID string.
func ExtractGoogleID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if m := googleURLPathIDRe.FindStringSubmatch(s); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	if strings.Contains(s, "://") || strings.Contains(s, "?") {
		if parsed, err := url.Parse(s); err == nil {
			if qid := strings.TrimSpace(parsed.Query().Get("id")); qid != "" {
				return qid
			}
			segs := strings.Split(strings.Trim(parsed.Path, "/"), "/")
			if len(segs) > 0 {
				last := strings.TrimSpace(segs[len(segs)-1])
				if last != "" && !strings.EqualFold(last, "edit") && !strings.EqualFold(last, "view") {
					return last
				}
			}
		}
	}
	return strings.Trim(s, "/")
}

// GoogleDriveClient uploads and updates Google Docs & Raw Alert JSON files in tenant folders.
type GoogleDriveClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewGoogleDriveClient creates a Google Drive REST v3 client.
func NewGoogleDriveClient(baseURL string) *GoogleDriveClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://www.googleapis.com"
	}
	return &GoogleDriveClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: netutil.NewResilientHTTPClient(30*time.Second, 10*time.Second),
	}
}

// UpsertGoogleDoc finds an existing Google Doc in folderID by exact title or creates a new one from HTML.
func (d *GoogleDriveClient) UpsertGoogleDoc(
	ctx context.Context,
	accessToken string,
	folderID string,
	title string,
	htmlContent string,
	sandboxMode bool,
) (fileID string, webURL string, simulated bool, err error) {
	return d.UpsertGoogleDocWithID(ctx, accessToken, folderID, "", title, htmlContent, sandboxMode)
}

// UpsertGoogleDocWithID updates an existing Google Doc directly by existingFileID (when non-empty),
// or finds/creates one in folderID from HTML.
func (d *GoogleDriveClient) UpsertGoogleDocWithID(
	ctx context.Context,
	accessToken string,
	folderID string,
	existingFileID string,
	title string,
	htmlContent string,
	sandboxMode bool,
) (fileID string, webURL string, simulated bool, err error) {
	fid := ExtractGoogleID(folderID)
	if sandboxMode {
		safe := strings.ReplaceAll(strings.TrimSpace(title), " ", "_")
		id := strings.TrimSpace(existingFileID)
		if id == "" {
			id = "sandbox-gdoc-" + safe
		}
		return id, fmt.Sprintf("sandbox:gdoc:%s/%s", fid, title), true, nil
	}
	return d.upsertFileWithID(ctx, accessToken, fid, existingFileID, title, "application/vnd.google-apps.document", "text/html", []byte(htmlContent))
}

// UpsertRawAlertJSON uploads or updates the sanitized raw alert JSON file in the tenant raw folder.
func (d *GoogleDriveClient) UpsertRawAlertJSON(
	ctx context.Context,
	accessToken string,
	folderID string,
	fileName string,
	rawJSON string,
	sandboxMode bool,
) (fileID string, webURL string, simulated bool, err error) {
	fid := ExtractGoogleID(folderID)
	if sandboxMode {
		return "sandbox-raw-" + fileName, fmt.Sprintf("sandbox:raw_alert:%s/%s", fid, fileName), true, nil
	}
	return d.upsertFileWithID(ctx, accessToken, fid, "", fileName, "application/json", "application/json", []byte(rawJSON))
}

// UpsertBinaryFile uploads or updates a report binary (PDF, DOCX, Markdown, etc.) in folderID.
func (d *GoogleDriveClient) UpsertBinaryFile(
	ctx context.Context,
	accessToken string,
	folderID string,
	fileName string,
	mimeType string,
	content []byte,
	sandboxMode bool,
) (fileID string, webURL string, simulated bool, err error) {
	return d.UpsertBinaryFileWithID(ctx, accessToken, folderID, "", fileName, mimeType, content, sandboxMode)
}

// UpsertBinaryFileWithID updates a report binary by existingFileID (when provided) or upserts by fileName in folderID.
func (d *GoogleDriveClient) UpsertBinaryFileWithID(
	ctx context.Context,
	accessToken string,
	folderID string,
	existingFileID string,
	fileName string,
	mimeType string,
	content []byte,
	sandboxMode bool,
) (fileID string, webURL string, simulated bool, err error) {
	fid := ExtractGoogleID(folderID)
	if sandboxMode {
		safe := strings.ReplaceAll(strings.TrimSpace(fileName), " ", "_")
		id := strings.TrimSpace(existingFileID)
		if id == "" {
			id = "sandbox-file-" + safe
		}
		return id, fmt.Sprintf("sandbox:drive_file:%s/%s", fid, fileName), true, nil
	}
	return d.upsertFileWithID(ctx, accessToken, fid, existingFileID, fileName, mimeType, mimeType, content)
}

// FindExistingFile searches a Google Drive folder for a non-trashed file matching exact name and mimeType.
func (d *GoogleDriveClient) FindExistingFile(ctx context.Context, accessToken, folderID, name, mime string) (string, error) {
	return d.findExistingFile(ctx, accessToken, ExtractGoogleID(folderID), name, mime)
}

func (d *GoogleDriveClient) upsertFileWithID(
	ctx context.Context,
	accessToken string,
	folderID string,
	knownFileID string,
	name string,
	targetMime string,
	sourceMime string,
	content []byte,
) (string, string, bool, error) {
	if strings.TrimSpace(accessToken) == "" {
		return "", "", false, fmt.Errorf("access token Google kosong")
	}

	existingID := ExtractGoogleID(knownFileID)
	if existingID != "" && !strings.HasPrefix(existingID, "sandbox") {
		fid, link, statusCode, err := d.executeMultipartUpload(ctx, accessToken, folderID, existingID, name, targetMime, sourceMime, content)
		if err == nil {
			return fid, link, false, nil
		}
		// If previously referenced Drive file was deleted (404), fall back to searching folderID / creating new file.
		if statusCode != http.StatusNotFound {
			return "", "", false, err
		}
		existingID = ""
	}

	if strings.TrimSpace(folderID) == "" {
		return "", "", false, fmt.Errorf("folder ID Google Drive kosong")
	}

	if existingID == "" {
		existingID, _ = d.findExistingFile(ctx, accessToken, folderID, name, targetMime)
	}

	fid, link, _, err := d.executeMultipartUpload(ctx, accessToken, folderID, existingID, name, targetMime, sourceMime, content)
	if err != nil {
		return "", "", false, err
	}
	return fid, link, false, nil
}

func (d *GoogleDriveClient) executeMultipartUpload(
	ctx context.Context,
	accessToken string,
	folderID string,
	existingID string,
	name string,
	targetMime string,
	sourceMime string,
	content []byte,
) (string, string, int, error) {
	meta := map[string]any{
		"name":     name,
		"mimeType": targetMime,
	}
	method := http.MethodPost
	endpoint := d.baseURL + "/upload/drive/v3/files?uploadType=multipart&supportsAllDrives=true&fields=id,webViewLink"
	if existingID != "" {
		method = http.MethodPatch
		endpoint = d.baseURL + "/upload/drive/v3/files/" + url.PathEscape(existingID) + "?uploadType=multipart&supportsAllDrives=true&fields=id,webViewLink"
	} else {
		meta["parents"] = []string{folderID}
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	metaHdr := make(textproto.MIMEHeader)
	metaHdr.Set("Content-Type", "application/json; charset=UTF-8")
	metaPart, err := mw.CreatePart(metaHdr)
	if err != nil {
		return "", "", 0, err
	}
	metaBytes, _ := json.Marshal(meta)
	_, _ = metaPart.Write(metaBytes)

	dataHdr := make(textproto.MIMEHeader)
	dataHdr.Set("Content-Type", sourceMime)
	dataPart, err := mw.CreatePart(dataHdr)
	if err != nil {
		return "", "", 0, err
	}
	_, _ = dataPart.Write(content)
	_ = mw.Close()

	req, err := http.NewRequestWithContext(ctx, method, endpoint, &body)
	if err != nil {
		return "", "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "multipart/related; boundary="+mw.Boundary())

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", resp.StatusCode, fmt.Errorf("drive upload HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var res struct {
		ID          string `json:"id"`
		WebViewLink string `json:"webViewLink"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", "", resp.StatusCode, err
	}
	if res.WebViewLink == "" && res.ID != "" {
		res.WebViewLink = "https://drive.google.com/file/d/" + res.ID + "/view"
	}
	return res.ID, res.WebViewLink, resp.StatusCode, nil
}

func (d *GoogleDriveClient) findExistingFile(ctx context.Context, accessToken, folderID, name, mime string) (string, error) {
	escapedName := strings.ReplaceAll(name, "'", "\\'")
	q := fmt.Sprintf("name = '%s' and '%s' in parents and mimeType = '%s' and trashed = false", escapedName, folderID, mime)
	u := d.baseURL + "/drive/v3/files?supportsAllDrives=true&includeItemsFromAllDrives=true&fields=files(id,name)&q=" + url.QueryEscape(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("drive search HTTP %d", resp.StatusCode)
	}
	var out struct {
		Files []struct {
			ID string `json:"id"`
		} `json:"files"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&out); err != nil {
		return "", err
	}
	if len(out.Files) == 0 {
		return "", nil
	}
	return out.Files[0].ID, nil
}
