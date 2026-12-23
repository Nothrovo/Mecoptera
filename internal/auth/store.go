package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	MaxAvatarBytes        = 256 * 1024
	MaxUIPreferencesBytes = 8 * 1024
	rateLimitWindow       = 5 * time.Minute
	rateLimitMaxRetries   = 10

	KeepSessionMaxTTL     = 8 * time.Hour
	IdleSessionTimeout    = 30 * time.Minute
	IdleSessionTimeoutSec = 1800
	ErrCodeSessionExpired = "session_expired"
	MsgSessionExpired     = "Sesi berakhir, silakan login ulang"
)

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	allowedAvatarMimes = map[string]struct{}{
		"image/png":  {},
		"image/jpeg": {},
		"image/webp": {},
	}
)

// APIError carries an HTTP status code and optional machine-readable error code for clean API error mapping.
type APIError struct {
	Status  int
	Message string
	Code    string
}

func (e *APIError) Error() string { return e.Message }

func errStatus(status int, msg string) error {
	return &APIError{Status: status, Message: msg}
}

// SessionInfo describes the server-enforced expiry policy for an authenticated session.
type SessionInfo struct {
	KeepSession    bool      `json:"keepSession"`
	ExpiresAt      time.Time `json:"expiresAt"`
	IdleTimeoutSec int       `json:"idleTimeoutSec"`
	LastSeenAt     time.Time `json:"lastSeenAt"`
}

// ComputeSessionParams derives the absolute expiry, idle timeout, and cookie MaxAge for a login session.
func ComputeSessionParams(now time.Time, keepSession bool) (expiresAt time.Time, idleTimeoutSec int, cookieMaxAgeSec int) {
	expiresAt = now.UTC().Add(KeepSessionMaxTTL)
	if keepSession {
		return expiresAt, 0, int(KeepSessionMaxTTL.Seconds())
	}
	return expiresAt, IdleSessionTimeoutSec, 0
}

// EvaluateSessionPolicy checks whether a session has exceeded its hard expiry or idle timeout.
func EvaluateSessionPolicy(now, expiresAt, lastSeenAt time.Time, keepSession bool, idleTimeoutSec int) error {
	if !now.Before(expiresAt) {
		return &APIError{
			Status:  http.StatusUnauthorized,
			Message: MsgSessionExpired,
			Code:    ErrCodeSessionExpired,
		}
	}
	if !keepSession {
		effIdle := idleTimeoutSec
		if effIdle <= 0 {
			effIdle = IdleSessionTimeoutSec
		}
		if !now.Before(lastSeenAt.Add(time.Duration(effIdle) * time.Second)) {
			return &APIError{
				Status:  http.StatusUnauthorized,
				Message: MsgSessionExpired,
				Code:    ErrCodeSessionExpired,
			}
		}
	}
	return nil
}

// User represents a sanitized Diptera account.
type User struct {
	ID              string     `json:"id"`
	Username        string     `json:"username"`
	DisplayName     string     `json:"displayName"`
	Role            string     `json:"role"`
	IsActive        bool       `json:"isActive"`
	HasAvatar       bool       `json:"hasAvatar"`
	AvatarUpdatedAt *time.Time `json:"avatarUpdatedAt,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
}

// CreateUserInput defines payload for creating a new user.
type CreateUserInput struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Password    string `json:"password"`
	Role        string `json:"role"`
}

// UpdateUserInput defines payload for editing an existing user.
type UpdateUserInput struct {
	DisplayName *string `json:"displayName"`
	Role        *string `json:"role"`
	IsActive    *bool   `json:"isActive"`
	Password    *string `json:"password"`
}

// Store manages users, sessions, avatars, and login rate-limiting.
type Store struct {
	pool       *pgxpool.Pool
	sessionTTL time.Duration

	rlMu     sync.Mutex
	attempts map[string][]time.Time
}

// NewStore creates an auth Store backed by PostgreSQL.
func NewStore(pool *pgxpool.Pool, sessionTTLHours int) *Store {
	if sessionTTLHours <= 0 {
		sessionTTLHours = 168
	}
	return &Store{
		pool:       pool,
		sessionTTL: time.Duration(sessionTTLHours) * time.Hour,
		attempts:   make(map[string][]time.Time),
	}
}

// resolveBootstrapAdminPasswordHash returns a validated scrypt hash for the initial admin account.
// If neither ADMIN_PASSWORD_HASH nor a plaintext ADMIN_PASSWORD (>= 8 chars) is supplied,
// it generates a random 20-character password using crypto/rand and reports it as generatedPlain.
func resolveBootstrapAdminPasswordHash(cfg config.Config) (pwHash string, generatedPlain string, err error) {
	pwHash = strings.TrimSpace(cfg.AdminPasswordHash)
	if IsValidPasswordHash(pwHash) {
		return pwHash, "", nil
	}
	pw := strings.TrimSpace(cfg.AdminPassword)
	if pw == "" {
		const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*"
		raw := make([]byte, 20)
		if _, err := rand.Read(raw); err != nil {
			return "", "", fmt.Errorf("generate bootstrap admin password: %w", err)
		}
		var b strings.Builder
		for _, v := range raw {
			b.WriteByte(alphabet[int(v)%len(alphabet)])
		}
		pw = b.String()
		generatedPlain = pw
	}
	pwHash, err = HashPassword(pw)
	if err != nil {
		return "", "", fmt.Errorf("hash bootstrap admin password: %w", err)
	}
	return pwHash, generatedPlain, nil
}

// EnsureBootstrapAdmin creates the initial admin user if the users table is empty.
func (s *Store) EnsureBootstrapAdmin(ctx context.Context, cfg config.Config) error {
	if s.pool == nil {
		return nil
	}
	var count int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	username, err := ValidateUsername(cfg.AdminUsername)
	if err != nil {
		username = "admin"
	}
	displayName := strings.TrimSpace(cfg.AdminDisplayName)
	if displayName == "" {
		displayName = "Administrator"
	}
	pwHash, generatedPlain, err := resolveBootstrapAdminPasswordHash(cfg)
	if err != nil {
		return err
	}

	const q = `
		INSERT INTO users (id, username, display_name, role, password_hash, is_active)
		VALUES ('usr_admin', $1, $2, 'admin', $3, TRUE)
		ON CONFLICT (id) DO NOTHING`
	if _, err := s.pool.Exec(ctx, q, username, displayName, pwHash); err != nil {
		return fmt.Errorf("insert bootstrap admin: %w", err)
	}
	if generatedPlain != "" {
		fmt.Printf("[BOOTSTRAP] Initial admin account created: username=%q temporary_password=%q (change immediately after login)\n", username, generatedPlain)
	}
	return nil
}

// Login validates credentials, enforces sliding-window rate limiting, and issues a session.
func (s *Store) Login(ctx context.Context, username, password string, keepSession bool, ip, userAgent string) (*User, string, SessionInfo, error) {
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return nil, "", SessionInfo{}, errStatus(http.StatusBadRequest, "Username dan password wajib diisi")
	}

	rlKey := strings.ToLower(cleanUser) + "|" + strings.TrimSpace(ip)
	if s.isRateLimited(rlKey) {
		return nil, "", SessionInfo{}, errStatus(http.StatusTooManyRequests, "Terlalu banyak percobaan login gagal. Coba lagi dalam 5 menit.")
	}

	var u User
	var pwHash string
	var hasAvatar bool
	const qUser = `
		SELECT id, username, display_name, role, password_hash, is_active,
		       (avatar_data IS NOT NULL) AS has_avatar, avatar_updated_at, created_at, updated_at
		FROM users
		WHERE LOWER(username) = LOWER($1)`
	err := s.pool.QueryRow(ctx, qUser, cleanUser).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Role, &pwHash, &u.IsActive,
		&hasAvatar, &u.AvatarUpdatedAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		s.recordFailure(rlKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", SessionInfo{}, errStatus(http.StatusUnauthorized, "Username atau password salah")
		}
		return nil, "", SessionInfo{}, fmt.Errorf("lookup user: %w", err)
	}
	u.HasAvatar = hasAvatar

	if !u.IsActive {
		s.recordFailure(rlKey)
		return nil, "", SessionInfo{}, errStatus(http.StatusForbidden, "Akun ini dinonaktifkan")
	}
	if !VerifyPassword(password, pwHash) {
		s.recordFailure(rlKey)
		return nil, "", SessionInfo{}, errStatus(http.StatusUnauthorized, "Username atau password salah")
	}

	s.clearFailures(rlKey)

	rawToken, err := GenerateSessionToken()
	if err != nil {
		return nil, "", SessionInfo{}, err
	}
	tokenHash := HashSessionToken(rawToken)
	now := time.Now().UTC()
	expiresAt, idleTimeoutSec, _ := ComputeSessionParams(now, keepSession)

	const qSess = `
		INSERT INTO sessions (token_hash, user_id, expires_at, keep_session, idle_timeout_sec, last_seen_at, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := s.pool.Exec(ctx, qSess, tokenHash, u.ID, expiresAt, keepSession, idleTimeoutSec, now, trimStr(userAgent, 240)); err != nil {
		return nil, "", SessionInfo{}, fmt.Errorf("create session: %w", err)
	}
	sess := SessionInfo{
		KeepSession:    keepSession,
		ExpiresAt:      expiresAt,
		IdleTimeoutSec: idleTimeoutSec,
		LastSeenAt:     now,
	}
	return &u, rawToken, sess, nil
}

// Authenticate resolves a raw session token into an active User and refreshes last_seen_at.
func (s *Store) Authenticate(ctx context.Context, rawToken string) (*User, error) {
	u, _, err := s.AuthenticateSession(ctx, rawToken, true)
	return u, err
}

// AuthenticateSession validates a session token against hard expiry and idle timeout rules.
// When touchLastSeen is false (passive check), last_seen_at is not updated so idle expiry remains accurate.
func (s *Store) AuthenticateSession(ctx context.Context, rawToken string, touchLastSeen bool) (*User, *SessionInfo, error) {
	if s.pool == nil || strings.TrimSpace(rawToken) == "" {
		return nil, nil, &APIError{Status: http.StatusUnauthorized, Message: MsgSessionExpired, Code: ErrCodeSessionExpired}
	}
	tokenHash := HashSessionToken(rawToken)
	var u User
	var sess SessionInfo
	const q = `
		SELECT u.id, u.username, u.display_name, u.role, u.is_active,
		       (u.avatar_data IS NOT NULL) AS has_avatar, u.avatar_updated_at, u.created_at, u.updated_at,
		       s.expires_at, s.last_seen_at, COALESCE(s.keep_session, FALSE), COALESCE(s.idle_timeout_sec, 1800)
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1`
	err := s.pool.QueryRow(ctx, q, tokenHash).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.IsActive,
		&u.HasAvatar, &u.AvatarUpdatedAt, &u.CreatedAt, &u.UpdatedAt,
		&sess.ExpiresAt, &sess.LastSeenAt, &sess.KeepSession, &sess.IdleTimeoutSec,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, &APIError{Status: http.StatusUnauthorized, Message: MsgSessionExpired, Code: ErrCodeSessionExpired}
		}
		return nil, nil, fmt.Errorf("authenticate session: %w", err)
	}
	if !u.IsActive {
		_, _ = s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
		return nil, nil, &APIError{Status: http.StatusUnauthorized, Message: MsgSessionExpired, Code: ErrCodeSessionExpired}
	}

	now := time.Now().UTC()
	if err := EvaluateSessionPolicy(now, sess.ExpiresAt, sess.LastSeenAt, sess.KeepSession, sess.IdleTimeoutSec); err != nil {
		_, _ = s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
		return nil, nil, err
	}

	if touchLastSeen {
		_, _ = s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = NOW() WHERE token_hash = $1`, tokenHash)
		sess.LastSeenAt = now
	}
	return &u, &sess, nil
}

// Logout deletes a session token.
func (s *Store) Logout(ctx context.Context, rawToken string) error {
	if s.pool == nil || strings.TrimSpace(rawToken) == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, HashSessionToken(rawToken))
	return err
}

// ChangeOwnPassword verifies the current password and updates the user's scrypt hash.
func (s *Store) ChangeOwnPassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if _, err := ValidatePassword(newPassword); err != nil {
		return err
	}
	var currentHash string
	if err := s.pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&currentHash); err != nil {
		return errStatus(http.StatusNotFound, "User tidak ditemukan")
	}
	if !VerifyPassword(currentPassword, currentHash) {
		return errStatus(http.StatusUnauthorized, "Password saat ini salah")
	}
	nextHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, nextHash, userID)
	return err
}

// ListUsers returns all users ordered by admin role first, then creation time.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	const q = `
		SELECT id, username, display_name, role, is_active,
		       (avatar_data IS NOT NULL) AS has_avatar, avatar_updated_at, created_at, updated_at
		FROM users
		ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, created_at ASC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(
			&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.IsActive,
			&u.HasAvatar, &u.AvatarUpdatedAt, &u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateUser registers a new Diptera account.
func (s *Store) CreateUser(ctx context.Context, in CreateUserInput) (*User, error) {
	username, err := ValidateUsername(in.Username)
	if err != nil {
		return nil, err
	}
	if _, err := ValidatePassword(in.Password); err != nil {
		return nil, err
	}
	role, err := ValidateRole(in.Role)
	if err != nil {
		return nil, err
	}
	displayName := trimStr(in.DisplayName, 80)
	if displayName == "" {
		displayName = username
	}

	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = LOWER($1))`, username).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, errStatus(http.StatusConflict, "Username sudah digunakan")
	}

	pwHash, err := HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	id := newUserID()
	var u User
	const q = `
		INSERT INTO users (id, username, display_name, role, password_hash, is_active)
		VALUES ($1, $2, $3, $4, $5, TRUE)
		RETURNING id, username, display_name, role, is_active, FALSE, avatar_updated_at, created_at, updated_at`
	if err := s.pool.QueryRow(ctx, q, id, username, displayName, role, pwHash).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.IsActive,
		&u.HasAvatar, &u.AvatarUpdatedAt, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return &u, nil
}

// UpdateUser updates an account while protecting the last active admin invariant.
func (s *Store) UpdateUser(ctx context.Context, id string, in UpdateUserInput) (*User, error) {
	var curRole string
	var curActive bool
	var curDisplay, curHash string
	err := s.pool.QueryRow(ctx, `SELECT display_name, role, is_active, password_hash FROM users WHERE id = $1`, id).
		Scan(&curDisplay, &curRole, &curActive, &curHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errStatus(http.StatusNotFound, "User tidak ditemukan")
		}
		return nil, err
	}

	nextDisplay := curDisplay
	if in.DisplayName != nil {
		trimmed := trimStr(*in.DisplayName, 80)
		if trimmed == "" {
			return nil, errStatus(http.StatusBadRequest, "Nama tampilan wajib diisi")
		}
		nextDisplay = trimmed
	}

	nextRole := curRole
	if in.Role != nil {
		r, err := ValidateRole(*in.Role)
		if err != nil {
			return nil, err
		}
		nextRole = r
	}

	nextActive := curActive
	if in.IsActive != nil {
		nextActive = *in.IsActive
	}

	if curRole == "admin" && curActive && (nextRole != "admin" || !nextActive) {
		otherAdmins, err := s.countOtherActiveAdmins(ctx, id)
		if err != nil {
			return nil, err
		}
		if otherAdmins == 0 {
			return nil, errStatus(http.StatusBadRequest, "Harus ada minimal satu akun admin yang aktif")
		}
	}

	nextHash := curHash
	if in.Password != nil && *in.Password != "" {
		if _, err := ValidatePassword(*in.Password); err != nil {
			return nil, err
		}
		h, err := HashPassword(*in.Password)
		if err != nil {
			return nil, err
		}
		nextHash = h
	}

	var u User
	const q = `
		UPDATE users
		SET display_name = $1, role = $2, is_active = $3, password_hash = $4, updated_at = NOW()
		WHERE id = $5
		RETURNING id, username, display_name, role, is_active,
		          (avatar_data IS NOT NULL) AS has_avatar, avatar_updated_at, created_at, updated_at`
	if err := s.pool.QueryRow(ctx, q, nextDisplay, nextRole, nextActive, nextHash, id).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.IsActive,
		&u.HasAvatar, &u.AvatarUpdatedAt, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if !nextActive {
		_, _ = s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
	}
	return &u, nil
}

// DeleteUser removes a user unless it is the caller or the last active admin.
func (s *Store) DeleteUser(ctx context.Context, targetID, actorID string) error {
	if targetID == actorID {
		return errStatus(http.StatusBadRequest, "Tidak bisa menghapus akun sendiri")
	}
	var role string
	var active bool
	err := s.pool.QueryRow(ctx, `SELECT role, is_active FROM users WHERE id = $1`, targetID).Scan(&role, &active)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errStatus(http.StatusNotFound, "User tidak ditemukan")
		}
		return err
	}
	if role == "admin" && active {
		others, err := s.countOtherActiveAdmins(ctx, targetID)
		if err != nil {
			return err
		}
		if others == 0 {
			return errStatus(http.StatusBadRequest, "Tidak bisa menghapus satu-satunya admin yang aktif")
		}
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, targetID)
	return err
}

func (s *Store) countOtherActiveAdmins(ctx context.Context, excludeID string) (int, error) {
	var cnt int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE AND id <> $1`, excludeID).Scan(&cnt)
	return cnt, err
}

// SetAvatar validates magic bytes and size (<= 256 KB) and stores the user's avatar.
func (s *Store) SetAvatar(ctx context.Context, userID, declaredMime string, data []byte) error {
	mimeType, err := ValidateAvatarPayload(declaredMime, data)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE users SET avatar_data = $1, avatar_mime = $2, avatar_updated_at = NOW() WHERE id = $3`, data, mimeType, userID)
	return err
}

// GetAvatar fetches avatar bytes and MIME type for a user.
func (s *Store) GetAvatar(ctx context.Context, userID string) ([]byte, string, error) {
	var data []byte
	var mimeType *string
	err := s.pool.QueryRow(ctx, `SELECT avatar_data, avatar_mime FROM users WHERE id = $1`, userID).Scan(&data, &mimeType)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", errStatus(http.StatusNotFound, "Avatar tidak ditemukan")
		}
		return nil, "", err
	}
	if len(data) == 0 || mimeType == nil {
		return nil, "", errStatus(http.StatusNotFound, "Avatar belum diatur")
	}
	return data, *mimeType, nil
}

// DeleteAvatar clears the user's avatar.
func (s *Store) DeleteAvatar(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE users SET avatar_data = NULL, avatar_mime = NULL, avatar_updated_at = NULL WHERE id = $1`, userID)
	return err
}

// ValidateAvatarPayload verifies MIME allowlist, size <= 256 KB, and image magic bytes.
func ValidateAvatarPayload(declaredMime string, data []byte) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(strings.Split(declaredMime, ";")[0]))
	if norm == "image/jpg" {
		norm = "image/jpeg"
	}
	if len(data) == 0 || len(data) > MaxAvatarBytes {
		return "", errStatus(http.StatusBadRequest, fmt.Sprintf("Ukuran foto profil maksimal %d KB", MaxAvatarBytes/1024))
	}
	sniffed := sniffImageMime(data)
	if sniffed == "" {
		return "", errStatus(http.StatusBadRequest, "Format gambar tidak valid (hanya PNG, JPEG, atau WebP)")
	}
	if norm != "" {
		if _, ok := allowedAvatarMimes[norm]; !ok {
			return "", errStatus(http.StatusBadRequest, "Tipe MIME foto profil harus PNG, JPEG, atau WebP")
		}
		if norm != sniffed {
			return "", errStatus(http.StatusBadRequest, "Isi file tidak cocok dengan tipe MIME gambar")
		}
	}
	return sniffed, nil
}

func sniffImageMime(b []byte) string {
	if len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return "image/png"
	}
	if len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff {
		return "image/jpeg"
	}
	if len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")) {
		return "image/webp"
	}
	return ""
}

// ValidateUIPreferences ensures user UI preferences are a valid JSON object within MaxUIPreferencesBytes.
func ValidateUIPreferences(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`), nil
	}
	if len(trimmed) > MaxUIPreferencesBytes {
		return nil, errStatus(http.StatusBadRequest, "Preferensi tampilan terlalu besar (maksimal 8 KB)")
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, errStatus(http.StatusBadRequest, "Preferensi tampilan harus berupa objek JSON yang valid")
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, errStatus(http.StatusBadRequest, "Preferensi tampilan harus berupa objek JSON yang valid")
	}
	normalized, err := json.Marshal(obj)
	if err != nil {
		return nil, errStatus(http.StatusBadRequest, "Gagal memproses preferensi tampilan")
	}
	if len(normalized) > MaxUIPreferencesBytes {
		return nil, errStatus(http.StatusBadRequest, "Preferensi tampilan terlalu besar (maksimal 8 KB)")
	}
	return json.RawMessage(normalized), nil
}

// GetUIPreferences loads UI preferences strictly for the given userID.
func (s *Store) GetUIPreferences(ctx context.Context, userID string) (json.RawMessage, error) {
	empty := json.RawMessage(`{}`)
	if s.pool == nil || strings.TrimSpace(userID) == "" {
		return empty, nil
	}
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(ui_preferences_json, '{}'::jsonb)::text FROM users WHERE id = $1`, userID).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return empty, nil
		}
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return empty, nil
	}
	return json.RawMessage(trimmed), nil
}

// SaveUIPreferences validates and stores UI preferences strictly for the given userID.
func (s *Store) SaveUIPreferences(ctx context.Context, userID string, prefs json.RawMessage) (json.RawMessage, error) {
	normalized, err := ValidateUIPreferences(prefs)
	if err != nil {
		return nil, err
	}
	if s.pool == nil || strings.TrimSpace(userID) == "" {
		return normalized, nil
	}
	tag, err := s.pool.Exec(ctx, `UPDATE users SET ui_preferences_json = $1::jsonb, updated_at = NOW() WHERE id = $2`, string(normalized), userID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, errStatus(http.StatusNotFound, "User tidak ditemukan")
	}
	return normalized, nil
}

// ValidateUsername validates username length and allowed characters.
func ValidateUsername(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if len(u) < 3 || len(u) > 40 {
		return "", errStatus(http.StatusBadRequest, "Username harus 3 sampai 40 karakter")
	}
	if !usernameRe.MatchString(u) {
		return "", errStatus(http.StatusBadRequest, "Username hanya boleh huruf, angka, titik (.), garis bawah (_), atau tanda hubung (-)")
	}
	return u, nil
}

// ValidatePassword validates password length boundaries.
func ValidatePassword(raw string) (string, error) {
	if len(raw) < 6 || len(raw) > 128 {
		return "", errStatus(http.StatusBadRequest, "Password harus 6 sampai 128 karakter")
	}
	return raw, nil
}

// ValidateRole validates RBAC role.
func ValidateRole(raw string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(raw))
	if r == "" {
		r = "analyst"
	}
	if r != "admin" && r != "analyst" {
		return "", errStatus(http.StatusBadRequest, "Role harus \"admin\" atau \"analyst\"")
	}
	return r, nil
}

func (s *Store) isRateLimited(key string) bool {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	now := time.Now()
	valid := pruneWindow(s.attempts[key], now)
	if len(valid) == 0 {
		delete(s.attempts, key)
		return false
	}
	s.attempts[key] = valid
	return len(valid) >= rateLimitMaxRetries
}

func (s *Store) recordFailure(key string) {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	now := time.Now()
	valid := pruneWindow(s.attempts[key], now)
	s.attempts[key] = append(valid, now)
}

func (s *Store) clearFailures(key string) {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	delete(s.attempts, key)
}

func pruneWindow(ts []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-rateLimitWindow)
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func newUserID() string {
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	return "usr_" + hex.EncodeToString(buf)
}

func trimStr(s string, max int) string {
	t := strings.TrimSpace(s)
	if len(t) > max {
		return t[:max]
	}
	return t
}
