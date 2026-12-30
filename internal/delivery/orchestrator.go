package delivery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/console"
	"github.com/HETSHI-PLAY/diptera/internal/crypto"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/iris"
	"github.com/HETSHI-PLAY/diptera/internal/secrets"
	"github.com/HETSHI-PLAY/diptera/internal/sse"
	"github.com/HETSHI-PLAY/diptera/internal/stats"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrAlreadySent prevents duplicate client notifications via idempotent channel guards.
var ErrAlreadySent = errors.New("channel sudah terkirim (proteksi anti-double-send aktif)")

// ChannelState mirrors a persistent row in delivery_channel_states.
type ChannelState struct {
	ID             int64     `json:"id"`
	RunID          string    `json:"runId"`
	Channel        string    `json:"channel"`
	Status         string    `json:"status"`
	IdempotencyKey string    `json:"idempotencyKey"`
	AttemptCount   int       `json:"attemptCount"`
	ExternalRef    string    `json:"externalRef,omitempty"`
	LastError      string    `json:"lastError,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// ChannelResult describes the outcome of a single delivery channel execution.
type ChannelResult struct {
	Channel        string `json:"channel"`
	Status         string `json:"status"` // sent | sandbox_simulated | skipped | failed
	IdempotencyKey string `json:"idempotencyKey"`
	ExternalRef    string `json:"externalRef,omitempty"`
	Error          string `json:"error,omitempty"`
	DurationMS     int64  `json:"durationMs"`
}

type runSnapshot struct {
	ID             string
	Workspace      string
	Mode           string
	SourceEngine   string
	Tenant         string
	TicketNumber   string
	IRISCaseID     string
	CaseName       string
	Classification string
	Severity       string
	ReportMarkdown string
	RawAlert       string
	CreatedByName  string
	DecidedBy      string
	GdocURL        string
	RawAlertURL    string
	IsDryRun       bool
	CreatedAt      time.Time
	RepeatOptions  map[string]any
	ParsedCtx      map[string]any
}

type tenantMeta struct {
	Key            string   `json:"key"`
	Label          string   `json:"label"`
	IrisCustomerID int      `json:"irisCustomerId"`
	GdocFolderID   string   `json:"gdocFolderId"`
	RawFolderID    string   `json:"rawFolderId"`
	Emails         []string `json:"emails,omitempty"`
}

// DriveStorageConfig controls workspace-level default Drive folders, uploaded report format, and naming templates.
type DriveStorageConfig struct {
	DefaultReportFolderID  string `json:"defaultReportFolderId,omitempty"`
	DefaultRawFolderID     string `json:"defaultRawFolderId,omitempty"`
	ReportFormat           string `json:"reportFormat,omitempty"`
	ReportFileNameTemplate string `json:"reportFileNameTemplate,omitempty"`
	RawFileNameTemplate    string `json:"rawFileNameTemplate,omitempty"`
}

type channelOrderCfg struct {
	Key     string `json:"key"`
	Enabled bool   `json:"enabled"`
	Order   int    `json:"order"`
}

type wsProfile struct {
	DeliveryDefaults map[string]bool
	Tenants          []tenantMeta
	Sheet            SheetConfig
	Drive            DriveStorageConfig
}

// Orchestrator executes independent, idempotent post-approval and SOC delivery channels.
type Orchestrator struct {
	pool         *pgxpool.Pool
	db           *db.Router
	runPoolCache sync.Map
	cfg          config.Config
	sandboxFn    func() bool
	iris         *iris.Client
	gotenberg    *GotenbergClient
	oauth        *GoogleOAuthManager
	drive        *GoogleDriveClient
	sheets       *GoogleSheetsClient
	telegram     *TelegramClient
	secrets      *secrets.Store
	sseHub       *sse.Hub
	console      *console.RingBuffer
}

// SetDBRouter wires a multi-database router for split core/asoc/soc/poc routing.
func (o *Orchestrator) SetDBRouter(r *db.Router) {
	if o != nil && r != nil {
		o.db = r
		if o.pool == nil {
			o.pool = r.Core()
		}
	}
}

func (o *Orchestrator) corePool() *pgxpool.Pool {
	if o != nil && o.db != nil {
		return o.db.Core()
	}
	if o != nil {
		return o.pool
	}
	return nil
}

func (o *Orchestrator) wsPool(ws string) *pgxpool.Pool {
	if o != nil && o.db != nil {
		return o.db.Workspace(ws)
	}
	if o != nil {
		return o.pool
	}
	return nil
}

func (o *Orchestrator) runPool(ctx context.Context, runID string) *pgxpool.Pool {
	if o == nil {
		return nil
	}
	cleanID := strings.TrimSpace(runID)
	if cleanID != "" {
		if v, ok := o.runPoolCache.Load(cleanID); ok {
			if p, ok := v.(*pgxpool.Pool); ok && p != nil {
				return p
			}
		}
		if o.db != nil && o.db.MultiDB {
			if _, p, ok := o.db.FindWorkspaceForID(ctx, "pipeline_runs", "id", cleanID, ""); ok && p != nil {
				o.runPoolCache.Store(cleanID, p)
				return p
			}
		}
	}
	return o.pool
}

// SetConsole wires the operational ring-buffer logger for Console troubleshooting visibility.
func (o *Orchestrator) SetConsole(c *console.RingBuffer) {
	if o != nil {
		o.console = c
	}
}

// SetSandboxResolver wires a dynamic global sandbox lookup.
func (o *Orchestrator) SetSandboxResolver(fn func() bool) {
	if o != nil {
		o.sandboxFn = fn
	}
}

func (o *Orchestrator) isSandbox() bool {
	if o != nil && o.sandboxFn != nil {
		return o.sandboxFn()
	}
	if o != nil {
		return o.cfg.SandboxMode
	}
	return true
}

// NewOrchestrator constructs a delivery Orchestrator wired to all connectors.
func NewOrchestrator(
	pool *pgxpool.Pool,
	cfg config.Config,
	irisClient *iris.Client,
	gotenberg *GotenbergClient,
	oauth *GoogleOAuthManager,
	drive *GoogleDriveClient,
	sheets *GoogleSheetsClient,
	telegram *TelegramClient,
	secretStore *secrets.Store,
	sseHub *sse.Hub,
) *Orchestrator {
	return &Orchestrator{
		pool:      pool,
		db:        db.NewSinglePoolRouter(pool),
		cfg:       cfg,
		iris:      irisClient,
		gotenberg: gotenberg,
		oauth:     oauth,
		drive:     drive,
		sheets:    sheets,
		telegram:  telegram,
		secrets:   secretStore,
		sseHub:    sseHub,
	}
}

// IdempotencyKey computes a deterministic 32-char SHA-256 key per run, channel, and IRIS case.
func IdempotencyKey(runID, channel, irisCaseID string) string {
	raw := strings.TrimSpace(runID) + "|" + strings.TrimSpace(channel) + "|" + strings.TrimSpace(irisCaseID)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:32]
}

// DeliverRun implements pipeline.DeliveryTrigger and returns nil if delivery finished without error.
func (o *Orchestrator) DeliverRun(ctx context.Context, runID string) error {
	results, err := o.DeliverRunChannels(ctx, runID)
	if err != nil {
		return err
	}
	for _, r := range results {
		if r.Status == "failed" {
			return fmt.Errorf("delivery partial failed on %s: %s", r.Channel, r.Error)
		}
	}
	return nil
}

// DeliverRunChannels runs all configured, enabled delivery channels idempotently.
func (o *Orchestrator) DeliverRunChannels(ctx context.Context, runID string) ([]ChannelResult, error) {
	if o == nil || o.pool == nil {
		return nil, fmt.Errorf("delivery orchestrator not initialized")
	}

	snap, err := o.loadRunSnapshot(ctx, runID)
	if err != nil {
		return nil, err
	}
	wsp := o.loadWorkspaceProfile(ctx, snap.Workspace)
	channels := o.orderedChannels(ctx)
	existing := o.loadExistingStates(ctx, runID)

	sandbox := o.isSandbox() || snap.IsDryRun
	var cachedPDF []byte
	results := make([]ChannelResult, 0, len(channels))
	anyFailed := false

	for _, ch := range channels {
		if !ch.Enabled {
			res := o.saveChannelSkip(ctx, snap, ch.Key, "Dinonaktifkan di Pipeline Studio")
			results = append(results, res)
			continue
		}
		if prev, ok := existing[ch.Key]; ok && (prev.Status == "sent" || prev.Status == "sandbox_simulated" || prev.Status == "skipped") &&
			!(ch.Key == "telegram_notif" && strings.Contains(prev.ExternalRef, "failed_notice")) {
			results = append(results, ChannelResult{
				Channel:        ch.Key,
				Status:         prev.Status,
				IdempotencyKey: prev.IdempotencyKey,
				ExternalRef:    prev.ExternalRef,
			})
			continue
		}

		res := o.executeChannel(ctx, snap, wsp, ch.Key, sandbox, &cachedPDF)
		if res.Status == "failed" {
			anyFailed = true
		}
		results = append(results, res)
	}

	finalStatus := "completed"
	if anyFailed {
		finalStatus = "delivery_partial_failed"
	} else if o.console != nil {
		o.console.Log("info", "delivery", fmt.Sprintf("Delivery selesai untuk %s", snap.ID), map[string]any{
			"runId":  snap.ID,
			"ticket": snap.TicketNumber,
			"tenant": snap.Tenant,
		})
	}
	rp := o.runPool(ctx, runID)
	if finalStatus == "completed" {
		_, _ = rp.Exec(ctx, `
			UPDATE pipeline_runs
			SET status = $1, current_step = $2,
			    completed_at = COALESCE(completed_at, NOW()),
			    finished_at = NOW(),
			    updated_at = NOW()
			WHERE id = $3`, finalStatus, finalStatus, runID)
	} else {
		_, _ = rp.Exec(ctx, `UPDATE pipeline_runs SET status = $1, current_step = $2, updated_at = NOW() WHERE id = $3`, finalStatus, finalStatus, runID)
	}
	_, _ = rp.Exec(ctx, `UPDATE history_entries SET status = $1, updated_at = NOW() WHERE id = $2`, finalStatus, runID)
	if o.sseHub != nil {
		o.sseHub.Publish("queue.updated", map[string]any{"runId": runID, "status": finalStatus})
	}
	return results, nil
}

// RetryChannel safely retries a failed or pending delivery channel without re-sending an already sent email.
func (o *Orchestrator) RetryChannel(ctx context.Context, runID, channel string) (ChannelResult, error) {
	return o.RetryChannelWithOptions(ctx, runID, channel, false)
}

// RetryChannelWithOptions retries a single delivery channel; force=true bypasses idempotency guards and overrides a disabled per-run repeat_options flag for that channel (while keeping workspace-support and Non-TP email guards).
func (o *Orchestrator) RetryChannelWithOptions(ctx context.Context, runID, channel string, force bool) (ChannelResult, error) {
	if o == nil || o.pool == nil {
		return ChannelResult{}, fmt.Errorf("delivery orchestrator not initialized")
	}
	existing := o.loadExistingStates(ctx, runID)
	if !force {
		if prev, ok := existing[channel]; ok {
			if channel == "email_smtp" && (prev.Status == "sent" || prev.Status == "sandbox_simulated") {
				return ChannelResult{}, ErrAlreadySent
			}
		}
	}

	snap, err := o.loadRunSnapshot(ctx, runID)
	if err != nil {
		return ChannelResult{}, err
	}
	wsp := o.loadWorkspaceProfile(ctx, snap.Workspace)
	sandbox := o.isSandbox() || snap.IsDryRun
	if o.console != nil {
		o.console.Log("info", "delivery", fmt.Sprintf("Memulai retry channel %s untuk %s", channel, snap.ID), map[string]any{
			"runId":   snap.ID,
			"ticket":  snap.TicketNumber,
			"tenant":  snap.Tenant,
			"channel": channel,
			"force":   force,
			"sandbox": sandbox,
		})
	}
	if force {
		snap.RepeatOptions = applyForcedChannelRepeatOption(snap.RepeatOptions, channel)
	}
	var cachedPDF []byte
	res := o.executeChannel(ctx, snap, wsp, channel, sandbox, &cachedPDF)

	// Re-evaluate aggregate run delivery status
	states, _ := o.ListChannelStates(ctx, runID)
	allOK, _, _ := SummarizeDeliveryOutcome(states)
	anyFailed := !allOK
	finalStatus := "completed"
	if anyFailed {
		finalStatus = "delivery_partial_failed"
	}

	// Keep Telegram synchronized with retry progress: send failure update if any channel is still failed,
	// or send the final success notification once all channels (including email_smtp) succeed.
	if channel != "telegram_notif" && o.shouldSendTelegramForRun(ctx, snap, wsp) {
		o.dispatchTelegramWithStates(ctx, snap, sandbox, channel, states)
	}

	rp := o.runPool(ctx, runID)
	if finalStatus == "completed" {
		_, _ = rp.Exec(ctx, `
			UPDATE pipeline_runs
			SET status = $1, current_step = $2,
			    completed_at = COALESCE(completed_at, NOW()),
			    finished_at = NOW(),
			    updated_at = NOW()
			WHERE id = $3`, finalStatus, finalStatus, runID)
	} else {
		_, _ = rp.Exec(ctx, `UPDATE pipeline_runs SET status = $1, current_step = $2, updated_at = NOW() WHERE id = $3`, finalStatus, finalStatus, runID)
	}
	_, _ = rp.Exec(ctx, `UPDATE history_entries SET status = $1, updated_at = NOW() WHERE id = $2`, finalStatus, runID)
	if o.sseHub != nil {
		o.sseHub.Publish("queue.updated", map[string]any{"runId": runID, "status": finalStatus})
	}
	return res, nil
}

// RetryAllChannels re-executes delivery fan-out for a run; when force=true, even previously succeeded/skipped channels are re-run.
func (o *Orchestrator) RetryAllChannels(ctx context.Context, runID string, force bool) ([]ChannelResult, error) {
	if o == nil || o.pool == nil {
		return nil, fmt.Errorf("delivery orchestrator not initialized")
	}
	snap, err := o.loadRunSnapshot(ctx, runID)
	if err != nil {
		return nil, err
	}
	wsp := o.loadWorkspaceProfile(ctx, snap.Workspace)
	channels := o.orderedChannels(ctx)
	existing := o.loadExistingStates(ctx, runID)
	sandbox := o.isSandbox() || snap.IsDryRun
	if o.console != nil {
		o.console.Log("info", "delivery", fmt.Sprintf("Memulai retry fan-out delivery untuk %s", snap.ID), map[string]any{
			"runId":   snap.ID,
			"ticket":  snap.TicketNumber,
			"tenant":  snap.Tenant,
			"force":   force,
			"sandbox": sandbox,
		})
	}

	var cachedPDF []byte
	results := make([]ChannelResult, 0, len(channels))
	for _, ch := range channels {
		if !ch.Enabled {
			res := o.saveChannelSkip(ctx, snap, ch.Key, "Dinonaktifkan di Pipeline Studio")
			results = append(results, res)
			continue
		}
		if !force {
			if prev, ok := existing[ch.Key]; ok && (prev.Status == "sent" || prev.Status == "sandbox_simulated" || prev.Status == "skipped") &&
				!(ch.Key == "telegram_notif" && strings.Contains(prev.ExternalRef, "failed_notice")) {
				results = append(results, ChannelResult{
					Channel:        ch.Key,
					Status:         prev.Status,
					IdempotencyKey: prev.IdempotencyKey,
					ExternalRef:    prev.ExternalRef,
				})
				continue
			}
		}
		res := o.executeChannel(ctx, snap, wsp, ch.Key, sandbox, &cachedPDF)
		results = append(results, res)
	}

	states, _ := o.ListChannelStates(ctx, runID)
	allOK, _, _ := SummarizeDeliveryOutcome(states)
	finalStatus := "completed"
	if !allOK {
		finalStatus = "delivery_partial_failed"
	}
	rp := o.runPool(ctx, runID)
	if finalStatus == "completed" {
		_, _ = rp.Exec(ctx, `
			UPDATE pipeline_runs
			SET status = $1, current_step = $2,
			    completed_at = COALESCE(completed_at, NOW()),
			    finished_at = NOW(),
			    updated_at = NOW()
			WHERE id = $3`, finalStatus, finalStatus, runID)
	} else {
		_, _ = rp.Exec(ctx, `UPDATE pipeline_runs SET status = $1, current_step = $2, updated_at = NOW() WHERE id = $3`, finalStatus, finalStatus, runID)
	}
	_, _ = rp.Exec(ctx, `UPDATE history_entries SET status = $1, updated_at = NOW() WHERE id = $2`, finalStatus, runID)
	if o.sseHub != nil {
		o.sseHub.Publish("queue.updated", map[string]any{"runId": runID, "status": finalStatus})
	}
	if o.console != nil {
		lvl := "info"
		if !allOK {
			lvl = "warn"
		}
		o.console.Log(lvl, "delivery", fmt.Sprintf("Retry fan-out delivery selesai (%s) untuk %s", finalStatus, snap.ID), map[string]any{
			"runId":   snap.ID,
			"ticket":  snap.TicketNumber,
			"tenant":  snap.Tenant,
			"force":   force,
			"status":  finalStatus,
			"sandbox": sandbox,
		})
	}
	return results, nil
}

// ListChannelStates returns persisted delivery states for a given run.
func (o *Orchestrator) ListChannelStates(ctx context.Context, runID string) ([]ChannelState, error) {
	rp := o.runPool(ctx, runID)
	if o == nil || rp == nil {
		return []ChannelState{}, nil
	}
	rows, err := rp.Query(ctx, `
		SELECT id, run_id, channel, status, idempotency_key, attempt_count, COALESCE(external_ref,''), COALESCE(last_error,''), updated_at
		FROM delivery_channel_states
		WHERE run_id = $1
		ORDER BY id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ChannelState{}
	for rows.Next() {
		var s ChannelState
		if err := rows.Scan(&s.ID, &s.RunID, &s.Channel, &s.Status, &s.IdempotencyKey, &s.AttemptCount, &s.ExternalRef, &s.LastError, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GDocSyncResult summarizes an automatic Google Doc synchronization attempt after inline or AI edits.
type GDocSyncResult struct {
	Synced  bool   `json:"synced"`
	Skipped bool   `json:"skipped"`
	WebURL  string `json:"webUrl,omitempty"`
	Warning string `json:"warning,omitempty"`
}

func driveTargetMimeAndName(docTitle, format string) (mimeType, fileName string) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "pdf":
		return "application/pdf", ensureFilenameExt(docTitle, ".pdf")
	case "docx":
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document", ensureFilenameExt(docTitle, ".docx")
	case "markdown", "md":
		return "text/markdown; charset=utf-8", ensureFilenameExt(docTitle, ".md")
	default:
		return "application/vnd.google-apps.document", docTitle
	}
}

func (o *Orchestrator) uploadReportToDrive(
	ctx context.Context,
	token string,
	folderID string,
	existingID string,
	docTitle string,
	format string,
	snap runSnapshot,
	sandbox bool,
	cachedPDF *[]byte,
) (string, string, bool, error) {
	if o == nil || o.drive == nil {
		return docTitle, "", sandbox, fmt.Errorf("Google Drive client belum siap")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "pdf":
		pdfBytes, pdfSim, pdfErr := o.ensurePDF(ctx, snap, sandbox, cachedPDF)
		if pdfErr != nil {
			return "", "", false, fmt.Errorf("gagal render PDF laporan untuk Drive: %w", pdfErr)
		}
		fileName := ensureFilenameExt(docTitle, ".pdf")
		_, webURL, sim, err := o.drive.UpsertBinaryFileWithID(ctx, token, folderID, existingID, fileName, "application/pdf", pdfBytes, sandbox || pdfSim)
		return fileName, webURL, sim, err
	case "docx":
		docxBytes, docxErr := BuildReportDOCX(snap.ReportMarkdown, docTitle)
		if docxErr != nil {
			return "", "", false, fmt.Errorf("gagal render DOCX laporan untuk Drive: %w", docxErr)
		}
		fileName := ensureFilenameExt(docTitle, ".docx")
		_, webURL, sim, err := o.drive.UpsertBinaryFileWithID(ctx, token, folderID, existingID, fileName, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docxBytes, sandbox)
		return fileName, webURL, sim, err
	case "markdown", "md":
		fileName := ensureFilenameExt(docTitle, ".md")
		_, webURL, sim, err := o.drive.UpsertBinaryFileWithID(ctx, token, folderID, existingID, fileName, "text/markdown; charset=utf-8", []byte(snap.ReportMarkdown), sandbox)
		return fileName, webURL, sim, err
	default:
		htmlDoc := BuildACADReportBundle(snap.ReportMarkdown, snap.Workspace, "", docTitle).GDocHTML
		_, webURL, sim, err := o.drive.UpsertGoogleDocWithID(ctx, token, folderID, existingID, docTitle, htmlDoc, sandbox)
		return docTitle, webURL, sim, err
	}
}

// SyncExistingReportGoogleDoc updates a previously delivered Google Doc in-place when a case is edited
// inline or revised by AI (especially after Reopen Case). If no existing Drive document exists yet,
// it skips cleanly to avoid leaving orphan drafts before approval.
func (o *Orchestrator) SyncExistingReportGoogleDoc(ctx context.Context, runID string, sandbox bool) GDocSyncResult {
	if o == nil || o.pool == nil || o.drive == nil || strings.TrimSpace(runID) == "" {
		return GDocSyncResult{Skipped: true}
	}
	snap, err := o.loadRunSnapshot(ctx, runID)
	if err != nil {
		return GDocSyncResult{Skipped: true}
	}
	if strings.EqualFold(snap.Workspace, "soc") {
		return GDocSyncResult{Skipped: true}
	}
	wsp := o.loadWorkspaceProfile(ctx, snap.Workspace)
	gdocEnabled := true
	for _, ch := range o.orderedChannels(ctx) {
		if ch.Key == "gdoc_drive" {
			gdocEnabled = ch.Enabled
			break
		}
	}
	if !gdocEnabled || !repeatFlag(snap.RepeatOptions, "uploadGdoc", wsp.DeliveryDefaults["uploadGdoc"]) {
		return GDocSyncResult{Skipped: true}
	}

	states := o.loadExistingStates(ctx, snap.ID)
	prevSt, hasPrev := states["gdoc_drive"]
	existingID := ""
	if hasPrev && strings.TrimSpace(prevSt.ExternalRef) != "" && !strings.HasPrefix(strings.TrimSpace(prevSt.ExternalRef), "sandbox:") {
		existingID = ExtractGoogleID(prevSt.ExternalRef)
	}

	tm := findTenantMeta(wsp.Tenants, snap.Tenant)
	folderID := ExtractGoogleID(nonEmptyDelivery(tm.GdocFolderID, wsp.Drive.DefaultReportFolderID))
	docTitle := renderDriveFilename(wsp.Drive.ReportFileNameTemplate, "{{ticket_number}} - {{case_name}}", snap)
	format := strings.ToLower(strings.TrimSpace(wsp.Drive.ReportFormat))
	if format == "" {
		format = "gdoc"
	}

	var token string
	if !sandbox && o.oauth != nil {
		var tokErr error
		token, tokErr = o.oauth.GetAccessToken(ctx)
		if tokErr != nil {
			// Only emit a warning if we already know a Google Doc existed on this run.
			if existingID != "" {
				if o.console != nil {
					o.console.Log("warn", "delivery", fmt.Sprintf("Sinkronisasi Google Doc dilewati untuk %s: %v", snap.ID, tokErr), map[string]any{"runId": snap.ID})
				}
				return GDocSyncResult{Warning: "Sinkronisasi Google Doc tertunda: " + tokErr.Error()}
			}
			return GDocSyncResult{Skipped: true}
		}
	}

	if existingID == "" && !sandbox && token != "" && folderID != "" {
		targetMime, fileName := driveTargetMimeAndName(docTitle, format)
		if foundID, fErr := o.drive.FindExistingFile(ctx, token, folderID, fileName, targetMime); fErr == nil && foundID != "" {
			existingID = foundID
		}
	}
	if existingID == "" {
		return GDocSyncResult{Skipped: true}
	}

	var cachedPDF []byte
	_, webURL, _, upErr := o.uploadReportToDrive(ctx, token, folderID, existingID, docTitle, format, snap, sandbox, &cachedPDF)
	if upErr != nil {
		if o.console != nil {
			o.console.Log("warn", "delivery", fmt.Sprintf("Gagal auto-update Google Doc untuk %s: %v", snap.ID, upErr), map[string]any{"runId": snap.ID, "fileId": existingID})
		}
		return GDocSyncResult{Warning: "Update Google Doc gagal: " + upErr.Error()}
	}

	if webURL != "" {
		if rp := o.runPool(ctx, snap.ID); rp != nil {
			_, _ = rp.Exec(ctx, `
				UPDATE delivery_channel_states
				SET external_ref = $1, last_error = NULL, updated_at = NOW()
				WHERE run_id = $2 AND channel = 'gdoc_drive'`, webURL, snap.ID)
		}
	}
	if o.console != nil {
		o.console.Log("info", "delivery", fmt.Sprintf("Google Doc otomatis diperbarui untuk %s", snap.ID), map[string]any{"runId": snap.ID, "webUrl": webURL})
	}
	return GDocSyncResult{Synced: true, WebURL: webURL}
}

// NotifyTelegramEvent sends plain-text operational alerts (e.g., deadline expiration warnings).
func (o *Orchestrator) NotifyTelegramEvent(ctx context.Context, text string, sandboxMode bool) {
	if o == nil || o.telegram == nil {
		return
	}
	botTok, chatID := o.loadTelegramConfig(ctx)
	_, _, _ = o.telegram.SendMessage(ctx, botTok, chatID, text, sandboxMode || o.isSandbox())
}

// NotifyTelegramHTMLEvent sends HTML-formatted Telegram notifications with safe plain-text fallback.
func (o *Orchestrator) NotifyTelegramHTMLEvent(ctx context.Context, htmlText string, sandboxMode bool) {
	if o == nil || o.telegram == nil {
		return
	}
	botTok, chatID := o.loadTelegramConfig(ctx)
	_, _, _ = o.telegram.SendHTMLMessage(ctx, botTok, chatID, htmlText, sandboxMode || o.isSandbox())
}

func normalizeDeliveryWorkspace(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "soc":
		return "soc"
	case "poc":
		return "poc"
	default:
		return "asoc"
	}
}

func (o *Orchestrator) executeChannel(
	ctx context.Context,
	snap runSnapshot,
	wsp wsProfile,
	channel string,
	sandbox bool,
	cachedPDF *[]byte,
) ChannelResult {
	start := time.Now()
	idem := IdempotencyKey(snap.ID, channel, snap.IRISCaseID)
	supportsDriveAndSheets := !strings.EqualFold(snap.Workspace, "soc")

	var status, ref, errMsg string
	skipReason := ""
	diag := map[string]any{
		"runId":     snap.ID,
		"ticket":    snap.TicketNumber,
		"tenant":    snap.Tenant,
		"workspace": snap.Workspace,
		"channel":   channel,
		"sandbox":   sandbox,
		"dryRun":    snap.IsDryRun,
	}

	irisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, sandbox), snap.Workspace)

	switch channel {
	case "iris_closed":
		diag["irisCaseId"] = snap.IRISCaseID
		if snap.IRISCaseID == "" {
			skipReason = "IRIS Case ID kosong"
		} else {
			statusID := 3
			if strings.EqualFold(strings.TrimSpace(snap.Classification), "False Positive") {
				statusID = 1
			}
			diag["statusId"] = statusID
			if err := o.iris.CloseCase(irisCtx, snap.IRISCaseID, statusID); err != nil {
				status, errMsg = "failed", err.Error()
			} else {
				_ = o.iris.LogTimeline(irisCtx, snap.IRISCaseID, "Mecoptera Approved & Closed", snap.CaseName)
				if sandbox {
					status, ref = "sandbox_simulated", "sandbox:iris_closed:"+snap.IRISCaseID
				} else {
					status, ref = "sent", "iris:closed:"+snap.IRISCaseID
				}
			}
		}

	case "pdf_gotenberg":
		sendPDF := repeatFlag(snap.RepeatOptions, "sendEmailPdf", wsp.DeliveryDefaults["sendEmailPdf"])
		if !sendPDF {
			skipReason = describeRepeatSkipReason("Render PDF", snap.RepeatOptions, "sendEmailPdf")
		} else {
			pdfBytes, sim, err := o.ensurePDF(ctx, snap, sandbox, cachedPDF)
			diag["pdfBytes"] = len(pdfBytes)
			if err != nil {
				status, errMsg = "failed", err.Error()
			} else if sim {
				status, ref = "sandbox_simulated", fmt.Sprintf("sandbox:pdf:%d_bytes", len(pdfBytes))
			} else {
				status, ref = "sent", fmt.Sprintf("gotenberg:pdf:%d_bytes", len(pdfBytes))
			}
		}

	case "email_smtp":
		sendEmail := repeatFlag(snap.RepeatOptions, "sendEmailPdf", wsp.DeliveryDefaults["sendEmailPdf"])
		if !sendEmail {
			skipReason = describeRepeatSkipReason("Email klien", snap.RepeatOptions, "sendEmailPdf")
		} else if !strings.EqualFold(strings.TrimSpace(snap.Classification), "True Positive") {
			skipReason = "Non-TP alert: email klien dilewati, notifikasi Telegram"
		} else {
			pdfBytes, _, pdfErr := o.ensurePDF(ctx, snap, sandbox, cachedPDF)
			diag["pdfBytes"] = len(pdfBytes)
			if pdfErr != nil {
				status, errMsg = "failed", "gagal render lampiran PDF: "+pdfErr.Error()
			} else {
				smtpCfg := o.loadSMTPConfig(ctx, snap.Workspace)
				recipients, _, _ := o.resolveTenantEmailsWithProfile(ctx, snap.Workspace, snap.Tenant, snap.IRISCaseID, sandbox, wsp, smtpCfg)
				diag["recipients"] = recipients
				diag["recipientCount"] = len(recipients)
				diag["smtpHost"] = smtpCfg.Host
				tpl := o.loadPromptContent(ctx, "email_html")
				host, dateRange := ExtractHeaderMetaFromMarkdown(snap.ReportMarkdown)
				sec1 := ExtractExecutiveSummary(snap.ReportMarkdown)
				emailHTML := RenderEmailTemplate(tpl, EmailTemplateData{
					CaseName:       snap.CaseName,
					Severity:       snap.Severity,
					Classification: snap.Classification,
					Ticket:         nonEmptyDelivery(snap.TicketNumber, snap.ID),
					Tenant:         nonEmptyDelivery(snap.Tenant, "-"),
					Workspace:      snap.Workspace,
					Host:           nonEmptyDelivery(host, "-"),
					DateRange:      nonEmptyDelivery(dateRange, "-"),
					IRISCaseID:     nonEmptyDelivery(snap.IRISCaseID, "-"),
					Summary:        sec1,
					SummaryHTML:    MarkdownToHTML(sec1),
				})
				pdfName := fmt.Sprintf("%s-%s.pdf", nonEmptyDelivery(snap.TicketNumber, snap.ID), nonEmptyDelivery(snap.Tenant, "case"))
				eRef, sim, err := SendReportEmail(ctx, smtpCfg, recipients, snap.CaseName, emailHTML, pdfName, pdfBytes, sandbox)
				if err != nil {
					status, errMsg = "failed", err.Error()
					if !sandbox && snap.IRISCaseID != "" && o.iris != nil {
						_ = o.iris.LogTimeline(irisCtx, snap.IRISCaseID, "Customer notification email failed to send", err.Error())
					}
				} else if sim {
					status, ref = "sandbox_simulated", eRef
				} else {
					status, ref = "sent", eRef
					if snap.IRISCaseID != "" && o.iris != nil {
						_ = o.iris.LogTimeline(irisCtx, snap.IRISCaseID, "Customer notification email sent", "Sent to "+strings.Join(recipients, ", "))
					}
				}
			}
		}

	case "gdoc_drive":
		if !supportsDriveAndSheets {
			skipReason = "Upload Google Doc tidak didukung pada workspace SOC"
		} else if !repeatFlag(snap.RepeatOptions, "uploadGdoc", wsp.DeliveryDefaults["uploadGdoc"]) {
			skipReason = describeRepeatSkipReason("Upload Google Doc", snap.RepeatOptions, "uploadGdoc")
		} else {
			states := o.loadExistingStates(ctx, snap.ID)
			existingID := ""
			if prevSt, ok := states["gdoc_drive"]; ok && prevSt.ExternalRef != "" && !strings.HasPrefix(strings.TrimSpace(prevSt.ExternalRef), "sandbox:") {
				existingID = ExtractGoogleID(prevSt.ExternalRef)
			}
			tm := findTenantMeta(wsp.Tenants, snap.Tenant)
			folderID := ExtractGoogleID(nonEmptyDelivery(tm.GdocFolderID, wsp.Drive.DefaultReportFolderID))
			docTitle := renderDriveFilename(wsp.Drive.ReportFileNameTemplate, "{{ticket_number}} - {{case_name}}", snap)
			format := strings.ToLower(strings.TrimSpace(wsp.Drive.ReportFormat))
			if format == "" {
				format = "gdoc"
			}
			diag["folderId"] = folderID
			diag["format"] = format
			diag["fileName"] = docTitle
			if existingID != "" {
				diag["existingFileId"] = existingID
			}
			var token string
			if !sandbox && o.oauth != nil {
				var tokErr error
				token, tokErr = o.oauth.GetAccessToken(ctx)
				if tokErr != nil {
					status, errMsg = "failed", tokErr.Error()
				}
			}
			if status == "" {
				fileName, webURL, sim, err := o.uploadReportToDrive(ctx, token, folderID, existingID, docTitle, format, snap, sandbox, cachedPDF)
				if fileName != "" {
					diag["fileName"] = fileName
				}
				if err != nil {
					status, errMsg = "failed", err.Error()
				} else if sim {
					status, ref = "sandbox_simulated", webURL
				} else {
					status, ref = "sent", webURL
				}
			}
		}

	case "raw_alert_drive":
		if !supportsDriveAndSheets {
			skipReason = "Upload Raw Alert JSON tidak didukung pada workspace SOC"
		} else if !repeatFlag(snap.RepeatOptions, "uploadRawAlert", wsp.DeliveryDefaults["uploadRawAlert"]) {
			skipReason = describeRepeatSkipReason("Upload Raw Alert JSON", snap.RepeatOptions, "uploadRawAlert")
		} else {
			tm := findTenantMeta(wsp.Tenants, snap.Tenant)
			folderID := ExtractGoogleID(nonEmptyDelivery(tm.RawFolderID, wsp.Drive.DefaultRawFolderID))
			fileName := ensureFilenameExt(renderDriveFilename(wsp.Drive.RawFileNameTemplate, "{{ticket_number}}_raw.json", snap), ".json")
			diag["folderId"] = folderID
			diag["fileName"] = fileName
			var token string
			if !sandbox && o.oauth != nil {
				var tokErr error
				token, tokErr = o.oauth.GetAccessToken(ctx)
				if tokErr != nil {
					status, errMsg = "failed", tokErr.Error()
				}
			}
			if status == "" {
				rawPayload := nonEmptyDelivery(snap.RawAlert, "{}")
				_, webURL, sim, err := o.drive.UpsertRawAlertJSON(ctx, token, folderID, fileName, rawPayload, sandbox)
				if err != nil {
					status, errMsg = "failed", err.Error()
				} else if sim {
					status, ref = "sandbox_simulated", webURL
				} else {
					status, ref = "sent", webURL
				}
			}
		}

	case "sheets_mttd":
		if !supportsDriveAndSheets {
			skipReason = "Append Google Sheets MTTD tidak didukung pada workspace SOC"
		} else if !repeatFlag(snap.RepeatOptions, "appendSheet", wsp.DeliveryDefaults["appendSheet"]) {
			skipReason = describeRepeatSkipReason("Append Google Sheets MTTD", snap.RepeatOptions, "appendSheet")
		} else {
			sid := ExtractGoogleID(wsp.Sheet.SpreadsheetID)
			sname := strings.TrimSpace(wsp.Sheet.SheetName)
			sortIdx := ResolveSortColumnIndex(wsp.Sheet, wsp.Sheet.Columns)
			sortOrd := nonEmptyDelivery(wsp.Sheet.SortOrder, "ASCENDING")
			diag["spreadsheetId"] = sid
			diag["sheetName"] = sname
			diag["sortColIdx"] = sortIdx
			diag["sortOrder"] = sortOrd

			var token string
			if !sandbox && o.oauth != nil {
				var tokErr error
				token, tokErr = o.oauth.GetAccessToken(ctx)
				if tokErr != nil {
					status, errMsg = "failed", tokErr.Error()
				}
			}
			if status == "" {
				if o.pool != nil {
					states := o.loadExistingStates(ctx, snap.ID)
					if st, ok := states["gdoc_drive"]; ok && st.ExternalRef != "" {
						snap.GdocURL = st.ExternalRef
					}
					if st, ok := states["raw_alert_drive"]; ok && st.ExternalRef != "" {
						snap.RawAlertURL = st.ExternalRef
					}
				}
				mttdRow := buildMTTDRowFromSnapshot(snap, time.Now())
				row := FormatDynamicSheetRow(mttdRow, wsp.Sheet.Columns)
				diag["columnsCount"] = len(row)
				diag["rowValues"] = row
				detail, err := o.sheets.AppendRowWithDetails(ctx, token, wsp.Sheet.SpreadsheetID, wsp.Sheet.SheetName, row, sortIdx, sortOrd, sandbox)
				diag["targetRange"] = detail.TargetRange
				diag["updatedRange"] = detail.UpdatedRange
				diag["updatedRows"] = detail.UpdatedRows
				diag["updatedCells"] = detail.UpdatedCells
				diag["sortApplied"] = detail.SortApplied
				if detail.SortSheetID != 0 {
					diag["sortSheetId"] = detail.SortSheetID
				}
				if detail.SortError != "" {
					diag["sortError"] = detail.SortError
				}
				if err != nil {
					status, errMsg = "failed", err.Error()
				} else if detail.Simulated {
					status, ref = "sandbox_simulated", detail.ExternalRef
				} else {
					status, ref = "sent", detail.ExternalRef
					if detail.UpdatedRows == 0 && detail.UpdatedRange == "" {
						diag["warning"] = "Google Sheets API mengembalikan 0 updatedRows"
					}
				}
			}
		}

	case "telegram_notif":
		notifyTG := repeatFlag(snap.RepeatOptions, "notifyTelegram", wsp.DeliveryDefaults["notifyTelegram"]) || !strings.EqualFold(strings.TrimSpace(snap.Classification), "True Positive")
		if !notifyTG || (!supportsDriveAndSheets && strings.EqualFold(strings.TrimSpace(snap.Classification), "True Positive")) {
			skipReason = "Notifikasi Telegram tidak diperlukan untuk mode ini"
		} else {
			states, _ := o.ListChannelStates(ctx, snap.ID)
			allOK, failed, succeeded := SummarizeDeliveryOutcome(states)
			botTok, chatID := o.loadTelegramConfig(ctx)
			msg, isFailure := o.composeTelegramMessageForStates(ctx, snap, states, failed, succeeded, "")
			diag["chatId"] = chatID
			diag["isFailureNotice"] = isFailure
			tRef, sim, err := o.telegram.SendHTMLMessage(ctx, botTok, chatID, msg, sandbox)
			if err != nil {
				status, errMsg = "failed", err.Error()
			} else if sim {
				status = "sandbox_simulated"
				if isFailure && !allOK {
					ref = "sandbox:telegram:failed_notice:" + strings.TrimPrefix(tRef, "sandbox:telegram:")
				} else {
					ref = tRef
				}
			} else {
				status = "sent"
				if isFailure && !allOK {
					ref = fmt.Sprintf("telegram:failed_notice:%s", chatID)
				} else {
					ref = tRef
				}
			}
		}

	default:
		skipReason = "Channel tidak dikenal"
	}

	if skipReason != "" {
		return o.saveChannelSkip(ctx, snap, channel, skipReason)
	}

	durMS := time.Since(start).Milliseconds()
	diag["status"] = status
	diag["durationMs"] = durMS
	if ref != "" {
		diag["externalRef"] = ref
	}
	if errMsg != "" {
		diag["cause"] = errMsg
	}

	if o.console != nil {
		lvl := "info"
		summaryMsg := fmt.Sprintf("Delivery %s selesai (%s) untuk %s", channel, status, snap.ID)
		if status == "failed" {
			lvl = "error"
			summaryMsg = fmt.Sprintf("Delivery %s gagal untuk %s: %s", channel, snap.ID, errMsg)
		} else if status == "sandbox_simulated" || diag["sortError"] != nil || diag["warning"] != nil {
			lvl = "warn"
			if status == "sandbox_simulated" {
				summaryMsg = fmt.Sprintf("Delivery %s dijalankan dalam mode Sandbox/Dry-Run untuk %s", channel, snap.ID)
			} else if se, ok := diag["sortError"].(string); ok && se != "" {
				summaryMsg = fmt.Sprintf("Delivery %s tertulis (%v), tetapi sort gagal: %s", channel, diag["updatedRange"], se)
			}
		} else if ur, ok := diag["updatedRange"].(string); ok && ur != "" {
			summaryMsg = fmt.Sprintf("Delivery %s tertulis ke %s (%v baris) untuk %s", channel, ur, diag["updatedRows"], snap.ID)
		}
		o.console.Log(lvl, "delivery", summaryMsg, diag)
	}

	stepOutput := ref
	if diagJSON, mErr := json.MarshalIndent(diag, "", "  "); mErr == nil {
		if stepOutput != "" {
			stepOutput = stepOutput + "\n\n" + string(diagJSON)
		} else {
			stepOutput = string(diagJSON)
		}
	}

	o.persistChannelState(ctx, snap.ID, channel, status, idem, ref, errMsg)
	o.recordDeliveryStep(ctx, snap.ID, channel, status, durMS, stepOutput, errMsg)
	if o.sseHub != nil {
		o.sseHub.Publish("delivery.updated", map[string]any{
			"runId":   snap.ID,
			"channel": channel,
			"status":  status,
			"ref":     ref,
			"error":   errMsg,
		})
	}
	return ChannelResult{
		Channel:        channel,
		Status:         status,
		IdempotencyKey: idem,
		ExternalRef:    ref,
		Error:          errMsg,
		DurationMS:     durMS,
	}
}

func (o *Orchestrator) ensurePDF(ctx context.Context, snap runSnapshot, sandbox bool, cachedPDF *[]byte) ([]byte, bool, error) {
	if cachedPDF != nil && len(*cachedPDF) > 0 {
		return *cachedPDF, sandbox, nil
	}
	css := o.loadPromptContent(ctx, "pdf_css")
	bundle := BuildACADReportBundle(snap.ReportMarkdown, snap.Workspace, css, snap.CaseName)
	pdfBytes, sim, err := o.gotenberg.ConvertHTMLBundle(ctx, bundle, sandbox)
	if err != nil {
		return nil, sim, err
	}
	if cachedPDF != nil {
		*cachedPDF = pdfBytes
	}
	return pdfBytes, sim, nil
}

func (o *Orchestrator) saveChannelSkip(ctx context.Context, snap runSnapshot, channel, reason string) ChannelResult {
	idem := IdempotencyKey(snap.ID, channel, snap.IRISCaseID)
	o.persistChannelState(ctx, snap.ID, channel, "skipped", idem, reason, "")
	o.recordDeliveryStep(ctx, snap.ID, channel, "skipped", 0, reason, "")
	if o.console != nil {
		o.console.Log("warn", "delivery", fmt.Sprintf("Delivery channel %s dilewati (%s)", channel, reason), map[string]any{
			"runId":     snap.ID,
			"ticket":    snap.TicketNumber,
			"tenant":    snap.Tenant,
			"workspace": snap.Workspace,
			"channel":   channel,
			"status":    "skipped",
			"reason":    reason,
		})
	}
	return ChannelResult{
		Channel:        channel,
		Status:         "skipped",
		IdempotencyKey: idem,
		ExternalRef:    reason,
	}
}

func (o *Orchestrator) persistChannelState(ctx context.Context, runID, channel, status, idemKey, extRef, errMsg string) {
	rp := o.runPool(ctx, runID)
	if o == nil || rp == nil {
		return
	}
	_, _ = rp.Exec(ctx, `
		INSERT INTO delivery_channel_states (run_id, channel, status, idempotency_key, attempt_count, external_ref, last_error, updated_at)
		VALUES ($1, $2, $3, $4, 1, NULLIF($5,''), NULLIF($6,''), NOW())
		ON CONFLICT (run_id, channel) DO UPDATE SET
			status       = EXCLUDED.status,
			attempt_count = delivery_channel_states.attempt_count + 1,
			external_ref = COALESCE(NULLIF(EXCLUDED.external_ref,''), delivery_channel_states.external_ref),
			last_error   = NULLIF($6,''),
			updated_at   = NOW()`,
		runID, channel, status, idemKey, extRef, crypto.RedactString(errMsg),
	)
}

func (o *Orchestrator) recordDeliveryStep(ctx context.Context, runID, channel, status string, durMS int64, outRef, errMsg string) {
	rp := o.runPool(ctx, runID)
	if o == nil || rp == nil {
		return
	}
	stepKey := "delivery_" + channel
	_, _ = rp.Exec(ctx, `
		INSERT INTO pipeline_step_logs (run_id, step_key, attempt, status, duration_ms, raw_output, error_message)
		VALUES (
			$1, $2,
			COALESCE((SELECT MAX(attempt) FROM pipeline_step_logs WHERE run_id = $1 AND step_key = $2), 0) + 1,
			$3, $4, NULLIF($5,''), NULLIF($6,'')
		)`,
		runID, stepKey, status, durMS, crypto.RedactString(outRef), crypto.RedactString(errMsg),
	)
}

func (o *Orchestrator) loadRunSnapshot(ctx context.Context, runID string) (runSnapshot, error) {
	var s runSnapshot
	rp := o.runPool(ctx, runID)
	if rp == nil {
		return s, fmt.Errorf("pipeline run %s tidak ditemukan", runID)
	}
	var repRaw, ctxRaw []byte
	err := rp.QueryRow(ctx, `
		SELECT id, workspace, mode, COALESCE(tenant,''), COALESCE(ticket_number,''), COALESCE(iris_case_id,''),
		       COALESCE(case_name,''), COALESCE(classification,''), COALESCE(severity,''),
		       COALESCE(report_markdown,''), COALESCE(raw_alert,''), COALESCE(created_by_name,''),
		       is_dry_run, created_at, repeat_options_json, parsed_context_json
		FROM pipeline_runs WHERE id = $1`, runID).Scan(
		&s.ID, &s.Workspace, &s.Mode, &s.Tenant, &s.TicketNumber, &s.IRISCaseID,
		&s.CaseName, &s.Classification, &s.Severity, &s.ReportMarkdown, &s.RawAlert, &s.CreatedByName,
		&s.IsDryRun, &s.CreatedAt, &repRaw, &ctxRaw,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return s, fmt.Errorf("pipeline run %s tidak ditemukan", runID)
		}
		return s, err
	}
	if len(repRaw) > 0 {
		_ = json.Unmarshal(repRaw, &s.RepeatOptions)
	}
	if len(ctxRaw) > 0 {
		_ = json.Unmarshal(ctxRaw, &s.ParsedCtx)
	}
	var rawSrc string
	_ = rp.QueryRow(ctx, `SELECT COALESCE(decided_by,'') FROM approvals WHERE job_id = $1 ORDER BY created_at DESC LIMIT 1`, runID).Scan(&s.DecidedBy)
	_ = rp.QueryRow(ctx, `SELECT COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''), '') FROM approvals WHERE job_id = $1 ORDER BY created_at DESC LIMIT 1`, runID).Scan(&rawSrc)
	if strings.TrimSpace(rawSrc) == "" {
		_ = rp.QueryRow(ctx, `SELECT COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''), '') FROM history_entries WHERE id = $1`, runID).Scan(&rawSrc)
	}
	s.SourceEngine = strings.ToLower(FormatSourceEngineLabel(rawSrc, s.ID))
	if strings.TrimSpace(s.ReportMarkdown) == "" {
		var hRaw []byte
		if err := rp.QueryRow(ctx, `SELECT data FROM history_entries WHERE id = $1`, runID).Scan(&hRaw); err == nil {
			var m map[string]any
			if json.Unmarshal(hRaw, &m) == nil {
				if md, ok := m["reportMarkdown"].(string); ok {
					s.ReportMarkdown = md
				}
			}
		}
	}
	return s, nil
}

func (o *Orchestrator) loadWorkspaceProfile(ctx context.Context, workspace string) wsProfile {
	wp := wsProfile{
		DeliveryDefaults: map[string]bool{},
		Sheet: SheetConfig{
			SpreadsheetID: "",
			SheetName:     "MTTD",
		},
		Drive: DriveStorageConfig{
			ReportFormat:           "gdoc",
			ReportFileNameTemplate: "{{ticket_number}} - {{case_name}}",
			RawFileNameTemplate:    "{{ticket_number}}_raw.json",
		},
	}
	var tenRaw, delRaw, shRaw []byte
	if cp := o.corePool(); cp != nil {
		if err := cp.QueryRow(ctx, `
			SELECT tenants_json, delivery_defaults_json, sheet_config_json
			FROM workspace_profiles WHERE workspace = $1`, strings.ToLower(strings.TrimSpace(workspace))).Scan(&tenRaw, &delRaw, &shRaw); err == nil {
			_ = json.Unmarshal(tenRaw, &wp.Tenants)
			_ = json.Unmarshal(delRaw, &wp.DeliveryDefaults)
			if len(shRaw) > 0 {
				var sh SheetConfig
				if json.Unmarshal(shRaw, &sh) == nil {
					if id := ExtractGoogleID(sh.SpreadsheetID); id != "" {
						wp.Sheet.SpreadsheetID = id
					}
					if strings.TrimSpace(sh.SheetName) != "" {
						wp.Sheet.SheetName = strings.TrimSpace(sh.SheetName)
					}
					if len(sh.Columns) > 0 {
						wp.Sheet.Columns = sh.Columns
					}
					wp.Sheet.SortColumnIndex = sh.SortColumnIndex
					if strings.TrimSpace(sh.SortOrder) != "" {
						wp.Sheet.SortOrder = strings.TrimSpace(sh.SortOrder)
					}
				}
				var rawMap struct {
					DriveConfig *DriveStorageConfig `json:"driveConfig"`
				}
				if json.Unmarshal(shRaw, &rawMap) == nil && rawMap.DriveConfig != nil {
					if fid := ExtractGoogleID(rawMap.DriveConfig.DefaultReportFolderID); fid != "" {
						wp.Drive.DefaultReportFolderID = fid
					}
					if fid := ExtractGoogleID(rawMap.DriveConfig.DefaultRawFolderID); fid != "" {
						wp.Drive.DefaultRawFolderID = fid
					}
					if f := strings.TrimSpace(rawMap.DriveConfig.ReportFormat); f != "" {
						wp.Drive.ReportFormat = f
					}
					if t := strings.TrimSpace(rawMap.DriveConfig.ReportFileNameTemplate); t != "" {
						wp.Drive.ReportFileNameTemplate = t
					}
					if t := strings.TrimSpace(rawMap.DriveConfig.RawFileNameTemplate); t != "" {
						wp.Drive.RawFileNameTemplate = t
					}
				}
			}
		}
	}
	return wp
}

// SyncWorkspaceSheetHeaders writes column headers into row 1 of the workspace's configured Google Sheet.
func (o *Orchestrator) SyncWorkspaceSheetHeaders(ctx context.Context, workspace string, override *SheetConfig) (string, int, error) {
	if o == nil || o.pool == nil || o.sheets == nil {
		return "", 0, fmt.Errorf("delivery orchestrator belum diinisialisasi")
	}
	wsp := o.loadWorkspaceProfile(ctx, workspace)
	cfg := wsp.Sheet
	if override != nil {
		if id := ExtractGoogleID(override.SpreadsheetID); id != "" {
			cfg.SpreadsheetID = id
		}
		if strings.TrimSpace(override.SheetName) != "" {
			cfg.SheetName = strings.TrimSpace(override.SheetName)
		}
		if len(override.Columns) > 0 {
			cfg.Columns = override.Columns
		}
	}
	cols := cfg.Columns
	if len(cols) == 0 {
		cols = DefaultMTTDColumns()
	}
	headers := make([]string, 0, len(cols))
	for i, c := range cols {
		h := strings.TrimSpace(c.Header)
		if h == "" {
			h = nonEmptyDelivery(c.Source, fmt.Sprintf("Kolom %d", i+1))
		}
		headers = append(headers, h)
	}
	sandbox := o.isSandbox()
	var token string
	if !sandbox && o.oauth != nil {
		tok, err := o.oauth.GetAccessToken(ctx)
		if err != nil {
			return "", 0, err
		}
		token = tok
	}
	sheetURL, err := o.sheets.SyncHeaders(ctx, token, cfg.SpreadsheetID, cfg.SheetName, headers, sandbox)
	if err != nil {
		return "", 0, err
	}
	return sheetURL, len(headers), nil
}

func (o *Orchestrator) orderedChannels(ctx context.Context) []channelOrderCfg {
	defaults := []channelOrderCfg{
		{Key: "iris_closed", Enabled: true, Order: 1},
		{Key: "pdf_gotenberg", Enabled: true, Order: 2},
		{Key: "email_smtp", Enabled: true, Order: 3},
		{Key: "gdoc_drive", Enabled: true, Order: 4},
		{Key: "raw_alert_drive", Enabled: true, Order: 5},
		{Key: "sheets_mttd", Enabled: true, Order: 6},
		{Key: "telegram_notif", Enabled: true, Order: 7},
	}
	var raw []byte
	if cp := o.corePool(); cp != nil {
		if err := cp.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'delivery_channels'`).Scan(&raw); err == nil {
			var parsed []channelOrderCfg
			if json.Unmarshal(raw, &parsed) == nil && len(parsed) > 0 {
				sort.SliceStable(parsed, func(i, j int) bool { return parsed[i].Order < parsed[j].Order })
				hasIris := false
				for _, p := range parsed {
					if p.Key == "iris_closed" {
						hasIris = true
						break
					}
				}
				if !hasIris {
					parsed = append([]channelOrderCfg{{Key: "iris_closed", Enabled: true, Order: 0}}, parsed...)
				}
				// Guarantee telegram_notif always runs LAST after email_smtp and all other delivery channels.
				nonTG := make([]channelOrderCfg, 0, len(parsed))
				var tgOnly []channelOrderCfg
				for _, p := range parsed {
					if p.Key == "telegram_notif" {
						tgOnly = append(tgOnly, p)
					} else {
						nonTG = append(nonTG, p)
					}
				}
				return append(nonTG, tgOnly...)
			}
		}
	}
	return defaults
}

// SummarizeDeliveryOutcome partitions non-telegram channels into failed vs succeeded states.
func SummarizeDeliveryOutcome(states []ChannelState) (allOK bool, failed []ChannelState, succeeded []string) {
	for _, st := range states {
		if st.Channel == "telegram_notif" {
			continue
		}
		switch st.Status {
		case "failed":
			failed = append(failed, st)
		case "sent", "sandbox_simulated":
			succeeded = append(succeeded, st.Channel)
		}
	}
	allOK = len(failed) == 0
	return allOK, failed, succeeded
}

func channelDisplayLabel(ch string) string {
	switch strings.TrimSpace(ch) {
	case "iris_closed":
		return "DFIR-IRIS Closed"
	case "pdf_gotenberg":
		return "PDF Gotenberg"
	case "email_smtp":
		return "Email SMTP"
	case "gdoc_drive":
		return "Google Doc"
	case "raw_alert_drive":
		return "Raw Alert JSON"
	case "sheets_mttd":
		return "Google Sheets MTTD"
	default:
		return ch
	}
}

// BuildTelegramDeliveryNotice formats either a clear failure/partial alert (when any channel failed)
// or the standard success notification (with an optional retry completion notice).
func BuildTelegramDeliveryNotice(baseSuccessMsg string, meta EmailTemplateData, failed []ChannelState, succeeded []string, retriedChannel string) (string, bool) {
	engine := FormatSourceEngineLabel(meta.SourceEngine, "")
	if len(failed) > 0 {
		var b strings.Builder
		b.WriteString("⚠️ <b>[DELIVERY GAGAL / PARSIAL]</b>\n")
		if strings.TrimSpace(retriedChannel) != "" {
			b.WriteString(fmt.Sprintf("Setelah Retry: %s\n", html.EscapeString(channelDisplayLabel(retriedChannel))))
		}
		irisID := strings.TrimPrefix(nonEmptyDelivery(meta.IRISCaseID, "-"), "#")
		b.WriteString(fmt.Sprintf("Tiket: %s | IRIS #%s\n", html.EscapeString(nonEmptyDelivery(meta.Ticket, "-")), html.EscapeString(nonEmptyDelivery(irisID, "-"))))
		b.WriteString(fmt.Sprintf("Tenant: %s (%s)\n", html.EscapeString(nonEmptyDelivery(meta.TenantLabel, nonEmptyDelivery(meta.Tenant, "-"))), html.EscapeString(strings.ToUpper(nonEmptyDelivery(meta.Workspace, "asoc")))))
		b.WriteString(fmt.Sprintf("Case: %s\n", html.EscapeString(nonEmptyDelivery(meta.CaseName, "-"))))
		b.WriteString("\n<b>Channel Gagal:</b>\n")
		for _, f := range failed {
			errTxt := strings.TrimSpace(f.LastError)
			if errTxt == "" {
				errTxt = "Error tidak diketahui"
			}
			if len(errTxt) > 220 {
				errTxt = errTxt[:217] + "..."
			}
			b.WriteString(fmt.Sprintf("- %s: %s\n", html.EscapeString(channelDisplayLabel(f.Channel)), html.EscapeString(errTxt)))
		}
		if len(succeeded) > 0 {
			okLabels := make([]string, 0, len(succeeded))
			for _, s := range succeeded {
				okLabels = append(okLabels, channelDisplayLabel(s))
			}
			b.WriteString(fmt.Sprintf("\n<b>Sudah Berhasil:</b> %s\n", html.EscapeString(strings.Join(okLabels, ", "))))
		}
		b.WriteString("\nSilakan perbaiki dan klik Retry di Mecoptera.\n\n")
		b.WriteString(fmt.Sprintf("<i>This message was sent automatically with %s</i>", html.EscapeString(engine)))
		return strings.TrimSpace(b.String()), true
	}

	msg := strings.TrimSpace(baseSuccessMsg)
	if strings.TrimSpace(retriedChannel) != "" {
		retryPhrase := fmt.Sprintf("Case ini sudah selesai diproses (Pembaruan Retry: %s berhasil dikirim). Makasih ya 😁", html.EscapeString(channelDisplayLabel(retriedChannel)))
		if strings.Contains(msg, "Case ini sudah selesai diproses. Makasih ya 😁") {
			msg = strings.Replace(msg, "Case ini sudah selesai diproses. Makasih ya 😁", retryPhrase, 1)
		} else {
			msg += fmt.Sprintf("\n\n✅ Pembaruan Retry: %s kini berhasil dikirim dan seluruh tahapan delivery telah selesai.", html.EscapeString(channelDisplayLabel(retriedChannel)))
		}
	}
	return msg, false
}

func (o *Orchestrator) shouldSendTelegramForRun(ctx context.Context, snap runSnapshot, wsp wsProfile) bool {
	channels := o.orderedChannels(ctx)
	tgEnabled := true
	for _, ch := range channels {
		if ch.Key == "telegram_notif" {
			tgEnabled = ch.Enabled
			break
		}
	}
	if !tgEnabled {
		return false
	}
	isNonSOC := !strings.EqualFold(snap.Workspace, "soc")
	notifyTG := wsp.DeliveryDefaults["notifyTelegram"] || !strings.EqualFold(strings.TrimSpace(snap.Classification), "True Positive")
	return notifyTG && (isNonSOC || !strings.EqualFold(strings.TrimSpace(snap.Classification), "True Positive"))
}

func extractRecipientsFromEmailRef(extRef string) string {
	ref := strings.TrimSpace(extRef)
	if ref == "" {
		return ""
	}
	rawRcpts := ""
	switch {
	case strings.HasPrefix(ref, "sandbox:email:"):
		rest := strings.TrimPrefix(ref, "sandbox:email:")
		// Format: <to>[|cc:<cc>]:<pdfFilename>
		if lastColon := strings.LastIndex(rest, ":"); lastColon > 0 {
			rawRcpts = rest[:lastColon]
		} else {
			rawRcpts = rest
		}
	case strings.HasPrefix(ref, "smtp:"):
		rest := strings.TrimPrefix(ref, "smtp:")
		// Format: <host>:<to>[|cc:<cc>]
		if firstColon := strings.Index(rest, ":"); firstColon >= 0 {
			rawRcpts = rest[firstColon+1:]
		}
	default:
		return ""
	}
	rawRcpts = strings.TrimSpace(rawRcpts)
	if rawRcpts == "" {
		return ""
	}
	toPart := rawRcpts
	ccPart := ""
	if idx := strings.Index(rawRcpts, "|cc:"); idx >= 0 {
		toPart = strings.TrimSpace(rawRcpts[:idx])
		ccPart = strings.TrimSpace(rawRcpts[idx+len("|cc:"):])
	}
	formatList := func(s string) string {
		parts := strings.Split(s, ",")
		clean := make([]string, 0, len(parts))
		for _, p := range parts {
			if tr := strings.TrimSpace(p); tr != "" {
				clean = append(clean, tr)
			}
		}
		return strings.Join(clean, ", ")
	}
	toFormatted := formatList(toPart)
	ccFormatted := formatList(ccPart)
	if ccFormatted != "" && toFormatted != "" {
		return toFormatted + " (CC: " + ccFormatted + ")"
	}
	return toFormatted
}

func (o *Orchestrator) composeTelegramMessageForStates(ctx context.Context, snap runSnapshot, states []ChannelState, failed []ChannelState, succeeded []string, retriedChannel string) (string, bool) {
	tgTpl := o.loadPromptContent(ctx, "telegram_message")
	wsp := o.loadWorkspaceProfile(ctx, snap.Workspace)
	tm := findTenantMeta(wsp.Tenants, snap.Tenant)
	tenantLabel := nonEmptyDelivery(tm.Label, snap.Tenant)

	emailSent := false
	recipientEmails := ""
	for _, st := range states {
		if st.Channel == "email_smtp" {
			if st.Status == "sent" || st.Status == "sandbox_simulated" {
				emailSent = true
				recipientEmails = extractRecipientsFromEmailRef(st.ExternalRef)
			}
			break
		}
	}
	isTP := strings.EqualFold(strings.TrimSpace(snap.Classification), "True Positive")
	if recipientEmails == "" && isTP {
		smtpCfg := o.loadSMTPConfig(ctx, snap.Workspace)
		rcpts, _, _ := o.resolveTenantEmailsWithProfile(ctx, snap.Workspace, snap.Tenant, snap.IRISCaseID, o.isSandbox() || snap.IsDryRun, wsp, smtpCfg)
		if len(rcpts) > 0 {
			recipientEmails = strings.Join(rcpts, ", ")
		}
	}

	engineLabel := FormatSourceEngineLabel(snap.SourceEngine, snap.ID)
	host, dateRange := ExtractHeaderMetaFromMarkdown(snap.ReportMarkdown)
	meta := EmailTemplateData{
		CaseName:        snap.CaseName,
		Severity:        snap.Severity,
		Classification:  snap.Classification,
		Ticket:          nonEmptyDelivery(snap.TicketNumber, snap.ID),
		Tenant:          nonEmptyDelivery(snap.Tenant, "-"),
		TenantLabel:     nonEmptyDelivery(tenantLabel, "-"),
		RecipientEmails: nonEmptyDelivery(recipientEmails, "-"),
		SourceEngine:    engineLabel,
		Workspace:       snap.Workspace,
		Host:            nonEmptyDelivery(host, "-"),
		DateRange:       nonEmptyDelivery(dateRange, "-"),
		IRISCaseID:      nonEmptyDelivery(snap.IRISCaseID, "-"),
		Summary:         ExtractExecutiveSummary(snap.ReportMarkdown),
	}

	trimmedTpl := strings.TrimSpace(tgTpl)
	if trimmedTpl == "" || trimmedTpl == LegacyTelegramTemplate {
		tgTpl = DefaultTelegramTemplate
	}

	var baseMsg string
	if !emailSent && (!isTP || meta.RecipientEmails == "-") && strings.TrimSpace(tgTpl) == DefaultTelegramTemplate {
		irisID := strings.TrimPrefix(nonEmptyDelivery(meta.IRISCaseID, "-"), "#")
		if irisID == "" {
			irisID = "-"
		}
		clsNote := nonEmptyDelivery(meta.Classification, "Non-TP")
		baseMsg = fmt.Sprintf(
			"✅ <b>Laporan case #%s - %s</b> (%s — email klien dilewati) untuk %s telah selesai diproses!\n\nCase ini sudah selesai diproses. Makasih ya 😁\n\n<i>This message was sent automatically with %s</i>",
			html.EscapeString(irisID),
			html.EscapeString(nonEmptyDelivery(meta.CaseName, "-")),
			html.EscapeString(clsNote),
			html.EscapeString(nonEmptyDelivery(meta.TenantLabel, "-")),
			html.EscapeString(engineLabel),
		)
	} else {
		baseMsg = RenderTelegramTemplate(tgTpl, meta)
	}
	return BuildTelegramDeliveryNotice(baseMsg, meta, failed, succeeded, retriedChannel)
}

func (o *Orchestrator) dispatchTelegramWithStates(ctx context.Context, snap runSnapshot, sandbox bool, retriedChannel string, states []ChannelState) {
	if o == nil || o.telegram == nil {
		return
	}
	start := time.Now()
	idem := IdempotencyKey(snap.ID, "telegram_notif", snap.IRISCaseID)
	allOK, failed, succeeded := SummarizeDeliveryOutcome(states)
	botTok, chatID := o.loadTelegramConfig(ctx)
	msg, isFailure := o.composeTelegramMessageForStates(ctx, snap, states, failed, succeeded, retriedChannel)
	tRef, sim, err := o.telegram.SendHTMLMessage(ctx, botTok, chatID, msg, sandbox)

	var status, ref, errMsg string
	if err != nil {
		status, errMsg = "failed", err.Error()
	} else if sim {
		status = "sandbox_simulated"
		if isFailure && !allOK {
			ref = "sandbox:telegram:failed_notice:" + strings.TrimPrefix(tRef, "sandbox:telegram:")
		} else {
			ref = tRef
		}
	} else {
		status = "sent"
		if isFailure && !allOK {
			ref = fmt.Sprintf("telegram:failed_notice:%s", chatID)
		} else {
			ref = tRef
		}
	}
	durMS := time.Since(start).Milliseconds()
	o.persistChannelState(ctx, snap.ID, "telegram_notif", status, idem, ref, errMsg)
	o.recordDeliveryStep(ctx, snap.ID, "telegram_notif", status, durMS, ref, errMsg)
	if o.sseHub != nil {
		o.sseHub.Publish("delivery.updated", map[string]any{
			"runId":   snap.ID,
			"channel": "telegram_notif",
			"status":  status,
			"ref":     ref,
			"error":   errMsg,
		})
	}
}

func (o *Orchestrator) loadExistingStates(ctx context.Context, runID string) map[string]ChannelState {
	states, err := o.ListChannelStates(ctx, runID)
	out := map[string]ChannelState{}
	if err != nil {
		return out
	}
	for _, st := range states {
		out[st.Channel] = st
	}
	return out
}

func (o *Orchestrator) loadPromptContent(ctx context.Context, key string) string {
	cp := o.corePool()
	if o == nil || cp == nil {
		return ""
	}
	var content string
	_ = cp.QueryRow(ctx, `SELECT content FROM prompt_templates WHERE key = $1`, key).Scan(&content)
	return content
}

func (o *Orchestrator) loadSMTPConfig(ctx context.Context, workspace string) SMTPConfig {
	ws := normalizeDeliveryWorkspace(workspace)
	isSOC := ws == "soc"
	secretKey := "smtp_config"
	defaultFromName := "ASOC Mecoptera"
	if isSOC {
		secretKey = "soc_smtp_config"
		defaultFromName = "SOC Mecoptera"
	} else if ws == "poc" {
		defaultFromName = "POC Mecoptera"
	}
	var cfg SMTPConfig
	if o.secrets != nil {
		if ws == "poc" {
			if ok, err := o.secrets.GetJSON(ctx, "poc_smtp_config", &cfg); err == nil && ok {
				if cfg.Port <= 0 {
					cfg.Port = 587
				}
				if cfg.RecipientsByTenant == nil {
					cfg.RecipientsByTenant = map[string][]string{}
				}
				return cfg
			}
		}
		if ok, err := o.secrets.GetJSON(ctx, secretKey, &cfg); err == nil && ok {
			if cfg.Port <= 0 {
				cfg.Port = 587
			}
			if cfg.RecipientsByTenant == nil {
				cfg.RecipientsByTenant = map[string][]string{}
			}
			return cfg
		}
	}
	if isSOC {
		return SMTPConfig{
			Host:               strings.TrimSpace(os.Getenv("SOC_SMTP_HOST")),
			Port:               587,
			Username:           strings.TrimSpace(os.Getenv("SOC_SMTP_USER")),
			Password:           os.Getenv("SOC_SMTP_PASS"),
			FromAddress:        strings.TrimSpace(os.Getenv("SOC_SMTP_FROM")),
			FromName:           defaultFromName,
			RecipientsByTenant: map[string][]string{},
		}
	}
	return SMTPConfig{
		Host:               strings.TrimSpace(os.Getenv("SMTP_HOST")),
		Port:               587,
		Username:           strings.TrimSpace(os.Getenv("SMTP_USER")),
		Password:           os.Getenv("SMTP_PASS"),
		FromAddress:        strings.TrimSpace(os.Getenv("SMTP_FROM")),
		FromName:           defaultFromName,
		RecipientsByTenant: map[string][]string{},
	}
}

func (o *Orchestrator) loadTelegramConfig(ctx context.Context) (string, string) {
	if o.secrets != nil {
		var tg struct {
			BotToken string `json:"botToken"`
			ChatID   string `json:"chatId"`
		}
		if ok, err := o.secrets.GetJSON(ctx, "telegram_config", &tg); err == nil && ok {
			return tg.BotToken, tg.ChatID
		}
	}
	return strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")), strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID"))
}

func findTenantMeta(list []tenantMeta, tenant string) tenantMeta {
	for _, t := range list {
		if strings.EqualFold(t.Key, tenant) || strings.EqualFold(t.Label, tenant) {
			return t
		}
	}
	return tenantMeta{}
}

func repeatFlag(m map[string]any, key string, fallback bool) bool {
	if m == nil {
		return fallback
	}
	v, ok := m[key].(bool)
	if !ok {
		return fallback
	}
	return v
}

func channelRepeatOptionKey(channel string) string {
	switch channel {
	case "pdf_gotenberg", "email_smtp":
		return "sendEmailPdf"
	case "gdoc_drive":
		return "uploadGdoc"
	case "raw_alert_drive":
		return "uploadRawAlert"
	case "sheets_mttd":
		return "appendSheet"
	case "telegram_notif":
		return "notifyTelegram"
	default:
		return ""
	}
}

func applyForcedChannelRepeatOption(opts map[string]any, channel string) map[string]any {
	key := channelRepeatOptionKey(channel)
	if key == "" {
		return opts
	}
	cloned := make(map[string]any, len(opts)+1)
	for k, v := range opts {
		cloned[k] = v
	}
	cloned[key] = true
	return cloned
}

func describeRepeatSkipReason(label string, opts map[string]any, key string) string {
	if opts != nil {
		if v, ok := opts[key].(bool); ok && !v {
			return fmt.Sprintf("%s dilewati karena tidak dicentang pada opsi case (repeat_options.%s = false)", label, key)
		}
	}
	return fmt.Sprintf("%s dilewati oleh konfigurasi default workspace", label)
}

func extractString(m map[string]any, key, fallback string) string {
	if m == nil {
		return fallback
	}
	if v, ok := m[key].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

func renderDriveFilename(tpl, fallbackTpl string, snap runSnapshot) string {
	useTpl := strings.TrimSpace(tpl)
	if useTpl == "" {
		useTpl = fallbackTpl
	}
	wib := stats.WIBLocation()
	dateWIB := snap.CreatedAt.In(wib).Format("2006-01-02")
	repls := map[string]string{
		"ticket":        nonEmptyDelivery(snap.TicketNumber, snap.ID),
		"ticket_number": nonEmptyDelivery(snap.TicketNumber, snap.ID),
		"iris_case_id":  strings.TrimPrefix(nonEmptyDelivery(snap.IRISCaseID, "-"), "#"),
		"case_name":     nonEmptyDelivery(snap.CaseName, "Incident Report"),
		"tenant":        nonEmptyDelivery(snap.Tenant, "-"),
		"severity":      nonEmptyDelivery(snap.Severity, "Medium"),
		"workspace":     strings.ToUpper(nonEmptyDelivery(snap.Workspace, "ASOC")),
		"date_wib":      dateWIB,
	}
	out := useTpl
	for k, v := range repls {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	out = strings.NewReplacer("/", "-", "\\", "-", "\r", " ", "\n", " ").Replace(out)
	out = strings.TrimSpace(out)
	if out == "" {
		return nonEmptyDelivery(snap.TicketNumber, snap.ID)
	}
	return out
}

func ensureFilenameExt(name, ext string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		trimmed = "report"
	}
	if !strings.HasSuffix(strings.ToLower(trimmed), strings.ToLower(ext)) {
		return trimmed + ext
	}
	return trimmed
}

func buildMTTDRowFromSnapshot(snap runSnapshot, closedAt time.Time) MTTDRow {
	rawMeta := extractRawAlertMetaForSheet(snap.RawAlert)
	wazuhID := extractString(snap.ParsedCtx, "wazuhId", nonEmptyDelivery(rawMeta.wazuhID, snap.TicketNumber))
	wazuhTS := rawMeta.wazuhTimestamp
	if wazuhTS.IsZero() {
		wazuhTS = snap.CreatedAt
	}
	host := extractString(snap.ParsedCtx, "host", rawMeta.affectedAgents)
	return MTTDRow{
		WazuhID:        wazuhID,
		Tenant:         snap.Tenant,
		WazuhTimestamp: wazuhTS,
		DetectedTime:   snap.CreatedAt,
		IRISCaseID:     snap.IRISCaseID,
		IRISClosedTime: closedAt,
		TicketNumber:   snap.TicketNumber,
		CaseName:       snap.CaseName,
		Severity:       snap.Severity,
		Classification: snap.Classification,
		SourceIPs:      rawMeta.sourceIPs,
		PrimaryIP:      rawMeta.primaryIP,
		AffectedAgents: host,
		RuleIDs:        rawMeta.ruleIDs,
		CreatedBy:      snap.CreatedByName,
		DecidedBy:      snap.DecidedBy,
		GdocURL:        snap.GdocURL,
		RawAlertURL:    snap.RawAlertURL,
		Workspace:      snap.Workspace,
	}
}

type sheetRawMeta struct {
	wazuhID        string
	wazuhTimestamp time.Time
	sourceIPs      string
	primaryIP      string
	affectedAgents string
	ruleIDs        string
}

func extractRawAlertMetaForSheet(raw string) sheetRawMeta {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return sheetRawMeta{}
	}
	var objs []map[string]any
	var top any
	if json.Unmarshal([]byte(trimmed), &top) == nil {
		switch tv := top.(type) {
		case []any:
			for _, it := range tv {
				if m, ok := it.(map[string]any); ok {
					objs = append(objs, unwrapOpenSearchSheetObj(m))
				}
			}
		case map[string]any:
			if hitsWrap, ok := tv["hits"].(map[string]any); ok {
				if hitsArr, ok := hitsWrap["hits"].([]any); ok {
					for _, it := range hitsArr {
						if m, ok := it.(map[string]any); ok {
							objs = append(objs, unwrapOpenSearchSheetObj(m))
						}
					}
				}
			}
			if len(objs) == 0 {
				objs = append(objs, unwrapOpenSearchSheetObj(tv))
			}
		}
	} else {
		for _, line := range strings.Split(trimmed, "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(line)), &m) == nil && m != nil {
				objs = append(objs, unwrapOpenSearchSheetObj(m))
			}
		}
	}
	if len(objs) == 0 {
		return sheetRawMeta{}
	}

	var out sheetRawMeta
	ipSet := map[string]struct{}{}
	agentSet := map[string]struct{}{}
	ruleSet := map[string]struct{}{}
	var ips, agents, rules []string
	for _, m := range objs {
		if out.wazuhID == "" {
			if id, _ := m["_id"].(string); strings.TrimSpace(id) != "" {
				out.wazuhID = strings.TrimSpace(id)
			} else if id, _ := m["id"].(string); strings.TrimSpace(id) != "" {
				out.wazuhID = strings.TrimSpace(id)
			}
		}
		if tsRaw, _ := m["timestamp"].(string); strings.TrimSpace(tsRaw) != "" {
			if parsedTS, ok := parseSheetTimestamp(tsRaw); ok {
				if out.wazuhTimestamp.IsZero() || parsedTS.Before(out.wazuhTimestamp) {
					out.wazuhTimestamp = parsedTS
				}
			}
		} else if tsRaw, _ := m["@timestamp"].(string); strings.TrimSpace(tsRaw) != "" {
			if parsedTS, ok := parseSheetTimestamp(tsRaw); ok {
				if out.wazuhTimestamp.IsZero() || parsedTS.Before(out.wazuhTimestamp) {
					out.wazuhTimestamp = parsedTS
				}
			}
		}
		if dataM, ok := m["data"].(map[string]any); ok {
			if sip, _ := dataM["srcip"].(string); strings.TrimSpace(sip) != "" {
				s := strings.TrimSpace(sip)
				if _, seen := ipSet[s]; !seen {
					ipSet[s] = struct{}{}
					ips = append(ips, s)
				}
			}
		}
		if agM, ok := m["agent"].(map[string]any); ok {
			if an, _ := agM["name"].(string); strings.TrimSpace(an) != "" {
				s := strings.TrimSpace(an)
				if _, seen := agentSet[s]; !seen {
					agentSet[s] = struct{}{}
					agents = append(agents, s)
				}
			}
		}
		if rM, ok := m["rule"].(map[string]any); ok {
			if rid, _ := rM["id"].(string); strings.TrimSpace(rid) != "" {
				s := strings.TrimSpace(rid)
				if _, seen := ruleSet[s]; !seen {
					ruleSet[s] = struct{}{}
					rules = append(rules, s)
				}
			}
		}
	}
	if len(ips) > 0 {
		out.primaryIP = ips[0]
		out.sourceIPs = strings.Join(ips, ", ")
	}
	if len(agents) > 0 {
		out.affectedAgents = strings.Join(agents, ", ")
	}
	if len(rules) > 0 {
		out.ruleIDs = strings.Join(rules, ", ")
	}
	return out
}

func unwrapOpenSearchSheetObj(m map[string]any) map[string]any {
	src, has := m["_source"].(map[string]any)
	if !has {
		return m
	}
	cloned := make(map[string]any, len(src)+1)
	for k, v := range src {
		cloned[k] = v
	}
	if id, _ := m["_id"].(string); strings.TrimSpace(id) != "" {
		if _, exists := cloned["_id"]; !exists {
			cloned["_id"] = id
		}
	}
	return cloned
}

func parseSheetTimestamp(s string) (time.Time, bool) {
	trimmed := strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000-0700", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

var manualFilenameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// ManualEmailDoc carries the resolved report snapshot used for manual tenant email preview & dispatch.
type ManualEmailDoc struct {
	SourceType     string
	SourceID       string
	RunID          string
	SourceEngine   string
	Workspace      string
	IRISCaseID     string
	TicketNumber   string
	CaseName       string
	CaseTenant     string
	Severity       string
	Classification string
	Status         string
	ApprovalStatus string
	Markdown       string
}

// ManualEmailRequest defines parameters for manual email preview or send.
type ManualEmailRequest struct {
	Workspace      string   `json:"workspace"`
	SourceType     string   `json:"sourceType"`
	SourceID       string   `json:"sourceId"`
	TargetTenant   string   `json:"targetTenant"`
	CustomTo       []string `json:"customTo,omitempty"`
	CC             []string `json:"cc,omitempty"`
	Subject        string   `json:"subject"`
	IntroNote      string   `json:"introNote,omitempty"`
	NotifyTelegram bool     `json:"notifyTelegram"`
	SentByUserID   string   `json:"-"`
	SentByName     string   `json:"-"`
}

// ManualEmailPreview represents the resolved recipients, HTML email body, PDF attachment name, and guardrail warnings.
type ManualEmailPreview struct {
	To              []string `json:"to"`
	CC              []string `json:"cc"`
	RecipientMode   string   `json:"recipientMode"`
	DefaultEmails   []string `json:"defaultEmails"`
	DefaultSource   string   `json:"defaultSource"`
	SMTPConfigured  bool     `json:"smtpConfigured"`
	Subject         string   `json:"subject"`
	HTMLBody        string   `json:"htmlBody"`
	PDFFilename     string   `json:"pdfFilename"`
	CaseTenant      string   `json:"caseTenant"`
	TargetTenant    string   `json:"targetTenant"`
	CrossTenant     bool     `json:"crossTenant"`
	IsFalsePositive bool     `json:"isFalsePositive"`
	NotApproved     bool     `json:"notApproved"`
	SandboxMode     bool     `json:"sandboxMode"`
}

// ManualEmailDispatch mirrors a row in manual_email_dispatches.
type ManualEmailDispatch struct {
	ID             string    `json:"id"`
	Workspace      string    `json:"workspace"`
	SourceType     string    `json:"sourceType"`
	SourceID       string    `json:"sourceId"`
	RunID          string    `json:"runId,omitempty"`
	IRISCaseID     string    `json:"irisCaseId,omitempty"`
	TicketNumber   string    `json:"ticketNumber,omitempty"`
	CaseName       string    `json:"caseName,omitempty"`
	CaseTenant     string    `json:"caseTenant,omitempty"`
	TargetTenant   string    `json:"targetTenant,omitempty"`
	RecipientMode  string    `json:"recipientMode"`
	ToEmails       []string  `json:"toEmails"`
	CCEmails       []string  `json:"ccEmails"`
	Subject        string    `json:"subject"`
	IntroNote      string    `json:"introNote,omitempty"`
	NotifyTelegram bool      `json:"notifyTelegram"`
	Status         string    `json:"status"`
	ExternalRef    string    `json:"externalRef,omitempty"`
	ErrorMessage   string    `json:"errorMessage,omitempty"`
	SentByUserID   string    `json:"sentByUserId,omitempty"`
	SentByName     string    `json:"sentByName,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// ManualEmailListResult represents paginated manual email dispatch history.
type ManualEmailListResult struct {
	Items  []ManualEmailDispatch `json:"items"`
	Total  int                   `json:"total"`
	Limit  int                   `json:"limit"`
	Offset int                   `json:"offset"`
}

// ResolveTenantDefaultEmails resolves a tenant's default recipient email list without exposing SMTP credentials.
func (o *Orchestrator) ResolveTenantDefaultEmails(ctx context.Context, workspace, tenant, irisCaseID string, sandbox bool) ([]string, string, bool) {
	if o == nil || o.pool == nil {
		return []string{}, "none", false
	}
	ws := normalizeDeliveryWorkspace(workspace)
	wsp := o.loadWorkspaceProfile(ctx, ws)
	smtpCfg := o.loadSMTPConfig(ctx, ws)
	return o.resolveTenantEmailsWithProfile(ctx, ws, tenant, irisCaseID, sandbox, wsp, smtpCfg)
}

func (o *Orchestrator) resolveTenantEmailsWithProfile(
	ctx context.Context,
	workspace string,
	tenant string,
	irisCaseID string,
	sandbox bool,
	wsp wsProfile,
	smtpCfg SMTPConfig,
) ([]string, string, bool) {
	smtpConfigured := strings.TrimSpace(smtpCfg.Host) != ""
	tm := findTenantMeta(wsp.Tenants, tenant)
	var recipients []string
	source := "none"

	for _, em := range tm.Emails {
		if trimmed := strings.TrimSpace(em); trimmed != "" {
			recipients = append(recipients, trimmed)
		}
	}
	if len(recipients) > 0 {
		source = "workspace_profile"
	}

	if len(recipients) == 0 && smtpCfg.RecipientsByTenant != nil {
		if r := smtpCfg.RecipientsByTenant[strings.ToLower(strings.TrimSpace(tenant))]; len(r) > 0 {
			recipients = append(recipients, r...)
		} else if tm.Key != "" {
			if r := smtpCfg.RecipientsByTenant[strings.ToLower(strings.TrimSpace(tm.Key))]; len(r) > 0 {
				recipients = append(recipients, r...)
			}
		}
		if len(recipients) > 0 {
			source = "smtp_config"
		}
	}

	if len(recipients) == 0 && !sandbox && o != nil && o.iris != nil {
		irisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, false), workspace)
		custID := tm.IrisCustomerID
		if custID == 0 && strings.TrimSpace(irisCaseID) != "" {
			if det, dErr := o.iris.GetCaseDetails(irisCtx, irisCaseID); dErr == nil {
				custID = det.CustomerID
			}
		}
		if custID > 0 {
			if irisContacts, cErr := o.iris.GetCustomerContacts(irisCtx, custID); cErr == nil && len(irisContacts) > 0 {
				recipients = append(recipients, irisContacts...)
				source = "iris_contacts"
			}
		}
	}

	if len(recipients) == 0 && sandbox {
		recipients = []string{fmt.Sprintf("soc-%s@sandbox.mecoptera.local", nonEmptyDelivery(tenant, "tenant"))}
		source = "sandbox"
	}

	if clean, err := NormalizeAndValidateEmails(recipients); err == nil {
		recipients = clean
	}
	if recipients == nil {
		recipients = []string{}
	}
	return recipients, source, smtpConfigured
}

func buildManualPDFFilename(doc ManualEmailDoc, targetTenant string) string {
	baseID := nonEmptyDelivery(doc.TicketNumber, doc.RunID)
	if baseID == "" {
		baseID = doc.SourceID
	}
	tenantPart := nonEmptyDelivery(targetTenant, doc.CaseTenant)
	if tenantPart == "" {
		tenantPart = "case"
	}
	raw := manualFilenameRe.ReplaceAllString(baseID+"-"+tenantPart, "-")
	raw = strings.Trim(raw, "-.")
	if raw == "" {
		raw = "incident-report"
	}
	return raw + ".pdf"
}

// PreviewManualEmail resolves recipients, guardrail flags, HTML body, and attachment metadata without sending.
func (o *Orchestrator) PreviewManualEmail(ctx context.Context, req ManualEmailRequest, doc ManualEmailDoc) (ManualEmailPreview, error) {
	ws := strings.ToLower(strings.TrimSpace(req.Workspace))
	if ws == "" {
		ws = strings.ToLower(strings.TrimSpace(doc.Workspace))
	}
	ws = normalizeDeliveryWorkspace(ws)
	sandbox := o.isSandbox()
	targetTenant := nonEmptyDelivery(strings.TrimSpace(req.TargetTenant), doc.CaseTenant)
	defaultEmails, defaultSource, smtpConfigured := o.ResolveTenantDefaultEmails(ctx, ws, targetTenant, doc.IRISCaseID, sandbox)

	customTo, err := NormalizeAndValidateEmails(req.CustomTo)
	if err != nil {
		return ManualEmailPreview{}, err
	}
	ccList, err := NormalizeAndValidateEmails(req.CC)
	if err != nil {
		return ManualEmailPreview{}, err
	}

	recipientMode := "tenant_default"
	effectiveTo := defaultEmails
	if len(customTo) > 0 {
		recipientMode = "custom_override"
		effectiveTo = customTo
	}
	if effectiveTo == nil {
		effectiveTo = []string{}
	}
	effectiveCC := dedupeCCAgainstTo(effectiveTo, ccList)
	if effectiveCC == nil {
		effectiveCC = []string{}
	}

	subject := nonEmptyDelivery(strings.TrimSpace(req.Subject), doc.CaseName)
	if subject == "" {
		subject = "Laporan Insiden Keamanan Siber"
	}
	tpl := o.loadPromptContent(ctx, "email_html")
	host, dateRange := ExtractHeaderMetaFromMarkdown(doc.Markdown)
	sec1 := ExtractExecutiveSummary(doc.Markdown)
	cls := nonEmptyDelivery(doc.Classification, "True Positive")
	sev := nonEmptyDelivery(doc.Severity, "Medium")
	emailHTML := RenderEmailTemplate(tpl, EmailTemplateData{
		CaseName:       nonEmptyDelivery(doc.CaseName, subject),
		Severity:       sev,
		Classification: cls,
		Ticket:         nonEmptyDelivery(doc.TicketNumber, doc.SourceID),
		Tenant:         nonEmptyDelivery(targetTenant, doc.CaseTenant),
		Workspace:      ws,
		Host:           nonEmptyDelivery(host, "-"),
		DateRange:      nonEmptyDelivery(dateRange, "-"),
		IRISCaseID:     nonEmptyDelivery(doc.IRISCaseID, "-"),
		Summary:        sec1,
		SummaryHTML:    MarkdownToHTML(sec1),
		IntroNote:      strings.TrimSpace(req.IntroNote),
	})

	crossTenant := strings.TrimSpace(doc.CaseTenant) != "" &&
		strings.TrimSpace(targetTenant) != "" &&
		!strings.EqualFold(strings.TrimSpace(doc.CaseTenant), strings.TrimSpace(targetTenant))
	isFP := strings.Contains(strings.ToLower(cls), "false")
	notApproved := !strings.EqualFold(strings.TrimSpace(doc.ApprovalStatus), "approved") &&
		!strings.EqualFold(strings.TrimSpace(doc.Status), "completed") &&
		!strings.EqualFold(strings.TrimSpace(doc.Status), "delivery_partial_failed")

	return ManualEmailPreview{
		To:              effectiveTo,
		CC:              effectiveCC,
		RecipientMode:   recipientMode,
		DefaultEmails:   defaultEmails,
		DefaultSource:   defaultSource,
		SMTPConfigured:  smtpConfigured,
		Subject:         subject,
		HTMLBody:        emailHTML,
		PDFFilename:     buildManualPDFFilename(doc, targetTenant),
		CaseTenant:      doc.CaseTenant,
		TargetTenant:    targetTenant,
		CrossTenant:     crossTenant,
		IsFalsePositive: isFP,
		NotApproved:     notApproved,
		SandboxMode:     sandbox,
	}, nil
}

// SendManualEmail renders PDF + HTML and sends the report email to resolved recipients, persisting a dispatch record.
func (o *Orchestrator) SendManualEmail(ctx context.Context, req ManualEmailRequest, doc ManualEmailDoc) (ManualEmailDispatch, error) {
	if o == nil || o.pool == nil {
		return ManualEmailDispatch{}, fmt.Errorf("delivery orchestrator not initialized")
	}
	prev, err := o.PreviewManualEmail(ctx, req, doc)
	if err != nil {
		return ManualEmailDispatch{}, err
	}
	if len(prev.To) == 0 {
		return ManualEmailDispatch{}, fmt.Errorf("daftar penerima email kosong — masukkan alamat email tujuan atau atur email default tenant")
	}

	ws := strings.ToLower(strings.TrimSpace(req.Workspace))
	if ws == "" {
		ws = strings.ToLower(strings.TrimSpace(doc.Workspace))
	}
	ws = normalizeDeliveryWorkspace(ws)

	dispatchID := newManualEmailID()
	status, extRef, sendErr := o.executeManualEmailDispatch(ctx, ws, prev, doc, req.NotifyTelegram)

	toJSON, _ := json.Marshal(prev.To)
	ccJSON, _ := json.Marshal(prev.CC)
	errStr := ""
	if sendErr != nil {
		errStr = crypto.RedactString(sendErr.Error())
	}

	_, dbErr := o.wsPool(ws).Exec(ctx, `
		INSERT INTO manual_email_dispatches (
			id, workspace, source_type, source_id, run_id, iris_case_id, ticket_number, case_name,
			case_tenant, target_tenant, recipient_mode, to_emails_json, cc_emails_json,
			subject, intro_note, notify_telegram, status, external_ref, error_message,
			sent_by_user_id, sent_by_name, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, NULLIF($5,''), NULLIF($6,''), NULLIF($7,''), NULLIF($8,''),
			NULLIF($9,''), NULLIF($10,''), $11, $12::jsonb, $13::jsonb,
			$14, NULLIF($15,''), $16, $17, NULLIF($18,''), NULLIF($19,''),
			NULLIF($20,''), NULLIF($21,''), NOW(), NOW()
		)`,
		dispatchID, ws, doc.SourceType, doc.SourceID, doc.RunID, doc.IRISCaseID, doc.TicketNumber, doc.CaseName,
		doc.CaseTenant, prev.TargetTenant, prev.RecipientMode, string(toJSON), string(ccJSON),
		prev.Subject, strings.TrimSpace(req.IntroNote), req.NotifyTelegram, status, extRef, errStr,
		req.SentByUserID, nonEmptyDelivery(req.SentByName, "Analis"),
	)
	if dbErr != nil {
		return ManualEmailDispatch{}, dbErr
	}

	rec, getErr := o.GetManualEmail(ctx, dispatchID)
	if getErr != nil || rec == nil {
		rec = &ManualEmailDispatch{
			ID:             dispatchID,
			Workspace:      ws,
			SourceType:     doc.SourceType,
			SourceID:       doc.SourceID,
			RunID:          doc.RunID,
			IRISCaseID:     doc.IRISCaseID,
			TicketNumber:   doc.TicketNumber,
			CaseName:       doc.CaseName,
			CaseTenant:     doc.CaseTenant,
			TargetTenant:   prev.TargetTenant,
			RecipientMode:  prev.RecipientMode,
			ToEmails:       prev.To,
			CCEmails:       prev.CC,
			Subject:        prev.Subject,
			IntroNote:      strings.TrimSpace(req.IntroNote),
			NotifyTelegram: req.NotifyTelegram,
			Status:         status,
			ExternalRef:    extRef,
			ErrorMessage:   errStr,
			SentByUserID:   req.SentByUserID,
			SentByName:     nonEmptyDelivery(req.SentByName, "Analis"),
			CreatedAt:      time.Now(),
			UpdatedAt:      time.Now(),
		}
	}
	if sendErr != nil {
		return *rec, sendErr
	}
	return *rec, nil
}

// RetryManualEmail re-attempts a failed manual email dispatch and updates its record in place.
func (o *Orchestrator) RetryManualEmail(ctx context.Context, id string, doc ManualEmailDoc) (ManualEmailDispatch, error) {
	if o == nil || o.pool == nil {
		return ManualEmailDispatch{}, fmt.Errorf("delivery orchestrator not initialized")
	}
	cur, err := o.GetManualEmail(ctx, id)
	if err != nil {
		return ManualEmailDispatch{}, err
	}
	if cur == nil {
		return ManualEmailDispatch{}, fmt.Errorf("riwayat pengiriman email tidak ditemukan")
	}
	if cur.Status != "failed" {
		return *cur, fmt.Errorf("hanya pengiriman berstatus failed yang dapat dikirim ulang")
	}

	req := ManualEmailRequest{
		Workspace:      cur.Workspace,
		SourceType:     cur.SourceType,
		SourceID:       cur.SourceID,
		TargetTenant:   cur.TargetTenant,
		CustomTo:       cur.ToEmails,
		CC:             cur.CCEmails,
		Subject:        cur.Subject,
		IntroNote:      cur.IntroNote,
		NotifyTelegram: cur.NotifyTelegram,
		SentByUserID:   cur.SentByUserID,
		SentByName:     cur.SentByName,
	}
	prev, err := o.PreviewManualEmail(ctx, req, doc)
	if err != nil {
		return ManualEmailDispatch{}, err
	}
	if len(prev.To) == 0 {
		return ManualEmailDispatch{}, fmt.Errorf("daftar penerima email kosong")
	}

	status, extRef, sendErr := o.executeManualEmailDispatch(ctx, cur.Workspace, prev, doc, cur.NotifyTelegram)
	errStr := ""
	if sendErr != nil {
		errStr = crypto.RedactString(sendErr.Error())
	}

	_, _ = o.wsPool(cur.Workspace).Exec(ctx, `
		UPDATE manual_email_dispatches
		SET status = $1,
		    external_ref = COALESCE(NULLIF($2,''), external_ref),
		    error_message = NULLIF($3,''),
		    updated_at = NOW()
		WHERE id = $4`, status, extRef, errStr, id)

	updated, _ := o.GetManualEmail(ctx, id)
	if updated == nil {
		updated = cur
		updated.Status = status
		updated.ExternalRef = extRef
		updated.ErrorMessage = errStr
	}
	if sendErr != nil {
		return *updated, sendErr
	}
	return *updated, nil
}

func (o *Orchestrator) executeManualEmailDispatch(
	ctx context.Context,
	ws string,
	prev ManualEmailPreview,
	doc ManualEmailDoc,
	notifyTelegram bool,
) (string, string, error) {
	sandbox := o.isSandbox()
	css := o.loadPromptContent(ctx, "pdf_css")
	bundle := BuildACADReportBundle(doc.Markdown, ws, css, nonEmptyDelivery(doc.CaseName, prev.Subject))
	pdfBytes, _, pdfErr := o.gotenberg.ConvertHTMLBundle(ctx, bundle, sandbox)
	if pdfErr != nil {
		errOut := fmt.Errorf("gagal render lampiran PDF: %w", pdfErr)
		o.logManualEmailSideEffects(ctx, ws, prev, doc, notifyTelegram, "failed", errOut.Error())
		return "failed", "", errOut
	}

	smtpCfg := o.loadSMTPConfig(ctx, ws)
	ref, sim, sendErr := SendReportEmailWithCC(ctx, smtpCfg, prev.To, prev.CC, prev.Subject, prev.HTMLBody, prev.PDFFilename, pdfBytes, sandbox)
	if sendErr != nil {
		o.logManualEmailSideEffects(ctx, ws, prev, doc, notifyTelegram, "failed", sendErr.Error())
		return "failed", "", sendErr
	}
	status := "sent"
	if sim {
		status = "sandbox_simulated"
	}
	o.logManualEmailSideEffects(ctx, ws, prev, doc, notifyTelegram, status, "")
	return status, ref, nil
}

func (o *Orchestrator) logManualEmailSideEffects(
	ctx context.Context,
	ws string,
	prev ManualEmailPreview,
	doc ManualEmailDoc,
	notifyTelegram bool,
	status string,
	errMsg string,
) {
	sandbox := o.isSandbox()
	rcptDesc := strings.Join(prev.To, ", ")
	if len(prev.CC) > 0 {
		rcptDesc += " (CC: " + strings.Join(prev.CC, ", ") + ")"
	}
	if !sandbox && strings.TrimSpace(doc.IRISCaseID) != "" && o.iris != nil {
		irisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, false), ws)
		if status == "failed" {
			_ = o.iris.LogTimeline(irisCtx, doc.IRISCaseID, "Manual report email failed", errMsg)
		} else {
			_ = o.iris.LogTimeline(irisCtx, doc.IRISCaseID, "Manual report email sent", fmt.Sprintf("Sent to %s (Tenant: %s)", rcptDesc, prev.TargetTenant))
		}
	}
	if o.console != nil {
		if status == "failed" {
			o.console.Log("error", "email", fmt.Sprintf("Kirim email manual gagal untuk %s: %s", nonEmptyDelivery(doc.TicketNumber, doc.SourceID), errMsg), map[string]any{
				"sourceId": doc.SourceID,
				"tenant":   prev.TargetTenant,
				"to":       prev.To,
			})
		} else {
			o.console.Log("info", "email", fmt.Sprintf("Email laporan manual terkirim ke %s (%s)", rcptDesc, prev.TargetTenant), map[string]any{
				"sourceId": doc.SourceID,
				"tenant":   prev.TargetTenant,
				"to":       prev.To,
				"mode":     prev.RecipientMode,
			})
		}
	}
	if notifyTelegram {
		wsp := o.loadWorkspaceProfile(ctx, ws)
		tm := findTenantMeta(wsp.Tenants, prev.TargetTenant)
		tenantLabel := nonEmptyDelivery(tm.Label, prev.TargetTenant)
		engineLabel := FormatSourceEngineLabel(doc.SourceEngine, nonEmptyDelivery(doc.RunID, doc.SourceID))
		irisID := strings.TrimPrefix(nonEmptyDelivery(doc.IRISCaseID, "-"), "#")
		if irisID == "" {
			irisID = "-"
		}
		var msg string
		if status == "failed" {
			msg = fmt.Sprintf(
				"⚠️ <b>[EMAIL MANUAL GAGAL]</b>\nTiket: %s | IRIS #%s\nTenant Tujuan: %s\nPenerima: %s\nError: %s\n\n<i>This message was sent automatically with %s</i>",
				html.EscapeString(nonEmptyDelivery(doc.TicketNumber, doc.SourceID)),
				html.EscapeString(irisID),
				html.EscapeString(nonEmptyDelivery(tenantLabel, "-")),
				html.EscapeString(rcptDesc),
				html.EscapeString(errMsg),
				html.EscapeString(engineLabel),
			)
		} else {
			msg = fmt.Sprintf(
				"✅ <b>Laporan case #%s - %s</b> sudah berhasil dikirim ke email %s, %s!\n\nCase ini sudah selesai diproses. Makasih ya 😁\n\n<i>This message was sent automatically with %s</i>",
				html.EscapeString(irisID),
				html.EscapeString(nonEmptyDelivery(doc.CaseName, prev.Subject)),
				html.EscapeString(rcptDesc),
				html.EscapeString(nonEmptyDelivery(tenantLabel, "-")),
				html.EscapeString(engineLabel),
			)
		}
		o.NotifyTelegramHTMLEvent(ctx, msg, sandbox)
	}
}

// ListManualEmails returns paginated manual email dispatch history for the workspace(s).
func (o *Orchestrator) ListManualEmails(ctx context.Context, workspace, q string, limit, offset int) (ManualEmailListResult, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	res := ManualEmailListResult{Items: []ManualEmailDispatch{}, Limit: limit, Offset: offset}
	if o == nil || o.pool == nil {
		return res, nil
	}

	pools := []db.WorkspacePool{{Name: normalizeDeliveryWorkspace(workspace), Pool: o.wsPool(workspace)}}
	if o.db != nil {
		pools = o.db.PoolsForWorkspaceParam(workspace)
	}
	perPoolLimit := limit + offset
	if len(pools) <= 1 {
		perPoolLimit = limit
	}

	where := []string{"1=1"}
	args := []any{}
	idx := 1
	ws := strings.ToLower(strings.TrimSpace(workspace))
	if ws != "" && ws != "all" && (o.db == nil || !o.db.MultiDB) {
		ws = normalizeDeliveryWorkspace(ws)
		where = append(where, fmt.Sprintf("workspace = $%d", idx))
		args = append(args, ws)
		idx++
	}
	if trimmedQ := strings.TrimSpace(q); trimmedQ != "" {
		where = append(where, fmt.Sprintf(`(
			LOWER(COALESCE(ticket_number,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(iris_case_id,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(case_name,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(target_tenant,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(sent_by_name,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(to_emails_json::text,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(cc_emails_json::text,'')) LIKE LOWER($%d)
		)`, idx, idx, idx, idx, idx, idx, idx))
		args = append(args, "%"+trimmedQ+"%")
		idx++
	}
	whereSQL := strings.Join(where, " AND ")

	allItems := make([]ManualEmailDispatch, 0, perPoolLimit)
	for _, wp := range pools {
		var subTotal int
		if err := wp.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM manual_email_dispatches WHERE `+whereSQL, args...).Scan(&subTotal); err != nil {
			return res, err
		}
		res.Total += subTotal

		poolOffset := 0
		if len(pools) == 1 {
			poolOffset = offset
		}
		qArgs := append(append([]any(nil), args...), perPoolLimit, poolOffset)
		rows, err := wp.Pool.Query(ctx, fmt.Sprintf(`
			SELECT id, workspace, source_type, source_id, COALESCE(run_id,''), COALESCE(iris_case_id,''),
			       COALESCE(ticket_number,''), COALESCE(case_name,''), COALESCE(case_tenant,''), COALESCE(target_tenant,''),
			       recipient_mode, to_emails_json, cc_emails_json, subject, COALESCE(intro_note,''),
			       notify_telegram, status, COALESCE(external_ref,''), COALESCE(error_message,''),
			       COALESCE(sent_by_user_id,''), COALESCE(sent_by_name,''), created_at, updated_at
			FROM manual_email_dispatches
			WHERE %s
			ORDER BY created_at DESC
			LIMIT $%d OFFSET $%d`, whereSQL, idx, idx+1), qArgs...)
		if err != nil {
			return res, err
		}
		for rows.Next() {
			item, scanErr := scanManualEmailRow(rows)
			if scanErr != nil {
				rows.Close()
				return res, scanErr
			}
			allItems = append(allItems, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return res, err
		}
		rows.Close()
	}
	if len(pools) > 1 {
		sort.SliceStable(allItems, func(i, j int) bool {
			return allItems[i].CreatedAt.After(allItems[j].CreatedAt)
		})
		if offset >= len(allItems) {
			res.Items = []ManualEmailDispatch{}
			return res, nil
		}
		end := offset + limit
		if end > len(allItems) {
			end = len(allItems)
		}
		res.Items = allItems[offset:end]
		return res, nil
	}
	res.Items = allItems
	return res, nil
}

// GetManualEmail fetches a single manual email dispatch by ID.
func (o *Orchestrator) GetManualEmail(ctx context.Context, id string) (*ManualEmailDispatch, error) {
	if o == nil || o.pool == nil {
		return nil, nil
	}
	cleanID := strings.TrimSpace(id)
	targetPool := o.pool
	if o.db != nil && o.db.MultiDB {
		if _, p, ok := o.db.FindWorkspaceForID(ctx, "manual_email_dispatches", "id", cleanID, ""); ok && p != nil {
			targetPool = p
		} else {
			return nil, nil
		}
	}
	row := targetPool.QueryRow(ctx, `
		SELECT id, workspace, source_type, source_id, COALESCE(run_id,''), COALESCE(iris_case_id,''),
		       COALESCE(ticket_number,''), COALESCE(case_name,''), COALESCE(case_tenant,''), COALESCE(target_tenant,''),
		       recipient_mode, to_emails_json, cc_emails_json, subject, COALESCE(intro_note,''),
		       notify_telegram, status, COALESCE(external_ref,''), COALESCE(error_message,''),
		       COALESCE(sent_by_user_id,''), COALESCE(sent_by_name,''), created_at, updated_at
		FROM manual_email_dispatches WHERE id = $1`, cleanID)
	item, err := scanManualEmailRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &item, nil
}

type manualEmailRowScanner interface {
	Scan(dest ...any) error
}

func scanManualEmailRow(r manualEmailRowScanner) (ManualEmailDispatch, error) {
	var d ManualEmailDispatch
	var toRaw, ccRaw []byte
	if err := r.Scan(
		&d.ID, &d.Workspace, &d.SourceType, &d.SourceID, &d.RunID, &d.IRISCaseID,
		&d.TicketNumber, &d.CaseName, &d.CaseTenant, &d.TargetTenant,
		&d.RecipientMode, &toRaw, &ccRaw, &d.Subject, &d.IntroNote,
		&d.NotifyTelegram, &d.Status, &d.ExternalRef, &d.ErrorMessage,
		&d.SentByUserID, &d.SentByName, &d.CreatedAt, &d.UpdatedAt,
	); err != nil {
		return d, err
	}
	d.ToEmails = []string{}
	d.CCEmails = []string{}
	if len(toRaw) > 0 {
		_ = json.Unmarshal(toRaw, &d.ToEmails)
	}
	if len(ccRaw) > 0 {
		_ = json.Unmarshal(ccRaw, &d.CCEmails)
	}
	return d, nil
}

func newManualEmailID() string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("mel_%s_%s", time.Now().UTC().Format("20060102150405"), hex.EncodeToString(b[:]))
}
