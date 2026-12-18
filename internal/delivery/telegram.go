package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/crypto"
	"github.com/HETSHI-PLAY/diptera/internal/netutil"
)

// TelegramClient dispatches operational notifications via Telegram Bot API.
type TelegramClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewTelegramClient creates a Telegram Bot API client using resilient IPv4 dialing (with DoH fallback) and a 25s timeout.
func NewTelegramClient(baseURL string) *TelegramClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.telegram.org"
	}
	return &TelegramClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: netutil.NewResilientHTTPClient(25*time.Second, 10*time.Second),
	}
}

// SendMessage delivers a plain-text Telegram message or returns a simulated stub in sandboxMode.
func (t *TelegramClient) SendMessage(ctx context.Context, botToken, chatID, text string, sandboxMode bool) (string, bool, error) {
	return t.SendMessageWithParseMode(ctx, botToken, chatID, text, "", sandboxMode)
}

// SendHTMLMessage delivers a Telegram HTML-formatted message with automatic plain-text fallback on parse errors.
func (t *TelegramClient) SendHTMLMessage(ctx context.Context, botToken, chatID, htmlText string, sandboxMode bool) (string, bool, error) {
	return t.SendMessageWithParseMode(ctx, botToken, chatID, htmlText, "HTML", sandboxMode)
}

// SendMessageWithParseMode delivers a Telegram message with an optional parseMode (e.g. "HTML").
// If Telegram rejects HTML entities (HTTP 400 parse error), it retries once as plain text without HTML tags.
func (t *TelegramClient) SendMessageWithParseMode(ctx context.Context, botToken, chatID, text, parseMode string, sandboxMode bool) (string, bool, error) {
	if sandboxMode {
		preview := strings.ReplaceAll(strings.TrimSpace(stripBasicHTMLTags(text)), "\n", " ")
		if len(preview) > 80 {
			preview = preview[:80] + "..."
		}
		return "sandbox:telegram:" + preview, true, nil
	}
	if strings.TrimSpace(botToken) == "" || strings.TrimSpace(chatID) == "" {
		return "", false, fmt.Errorf("botToken atau chatId Telegram belum dikonfigurasi")
	}

	ref, err := t.sendOnce(ctx, botToken, chatID, text, parseMode)
	if err != nil && strings.TrimSpace(parseMode) != "" && isTelegramParseEntityError(err) {
		plain := stripBasicHTMLTags(text)
		ref, err = t.sendOnce(ctx, botToken, chatID, plain, "")
	}
	if err != nil {
		return "", false, err
	}
	return ref, false, nil
}

func (t *TelegramClient) sendOnce(ctx context.Context, botToken, chatID, text, parseMode string) (string, error) {
	u := fmt.Sprintf("%s/bot%s/sendMessage", t.baseURL, strings.TrimSpace(botToken))
	bodyMap := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if strings.TrimSpace(parseMode) != "" {
		bodyMap["parse_mode"] = strings.TrimSpace(parseMode)
	}
	payload, _ := json.Marshal(bodyMap)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("%s", crypto.RedactString(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s", crypto.RedactString(err.Error()))
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return fmt.Sprintf("telegram:%s", chatID), nil
}

func isTelegramParseEntityError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "telegram http 400") && strings.Contains(lower, "can't parse")
}

func stripBasicHTMLTags(s string) string {
	r := strings.NewReplacer(
		"<b>", "", "</b>", "",
		"<i>", "", "</i>", "",
		"<code>", "", "</code>", "",
		"&amp;", "&",
		"&lt;", "<",
		"&gt;", ">",
	)
	return r.Replace(s)
}
