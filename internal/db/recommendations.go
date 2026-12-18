package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// RecommendationItem stores a reusable Lego-style recommendation block for Section 7 reports.
type RecommendationItem struct {
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Category     string    `json:"category"`
	Content      string    `json:"content"`
	Tags         []string  `json:"tags"`
	AlertTypes   []string  `json:"alertTypes"`
	SeverityHint string    `json:"severityHint"`
	UsageCount   int       `json:"usageCount"`
	CreatedBy    string    `json:"createdBy"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
	MatchScore   int       `json:"matchScore,omitempty"`
	MatchReasons []string  `json:"matchReasons,omitempty"`
}

func newRecommendationID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("rec_%s_%s", time.Now().UTC().Format("20060102150405"), hex.EncodeToString(b[:]))
}

func normalizeStringSlice(list []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	return out
}

func normalizeSeverityHint(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "all"
	}
}

// ListRecommendations returns all matching recommendation blocks and distinct categories ordered by popularity.
func ListRecommendations(ctx context.Context, pool *pgxpool.Pool, q, category, severity string) ([]RecommendationItem, []string, error) {
	if pool == nil {
		return []RecommendationItem{}, []string{}, nil
	}

	where := []string{"1=1"}
	args := []any{}
	idx := 1

	if trimCat := strings.TrimSpace(category); trimCat != "" && !strings.EqualFold(trimCat, "all") {
		where = append(where, fmt.Sprintf("LOWER(category) = LOWER($%d)", idx))
		args = append(args, trimCat)
		idx++
	}
	if trimSev := strings.TrimSpace(severity); trimSev != "" && !strings.EqualFold(trimSev, "all") {
		where = append(where, fmt.Sprintf("(LOWER(severity_hint) = LOWER($%d) OR LOWER(severity_hint) = 'all')", idx))
		args = append(args, trimSev)
		idx++
	}
	if trimQ := strings.TrimSpace(q); trimQ != "" {
		like := "%" + trimQ + "%"
		where = append(where, fmt.Sprintf(`(
			LOWER(title) LIKE LOWER($%d) OR
			LOWER(category) LIKE LOWER($%d) OR
			LOWER(content) LIKE LOWER($%d) OR
			LOWER(tags_json::text) LIKE LOWER($%d) OR
			LOWER(alert_types_json::text) LIKE LOWER($%d)
		)`, idx, idx, idx, idx, idx))
		args = append(args, like)
		idx++
	}

	sqlStr := fmt.Sprintf(`
		SELECT id, title, category, content, tags_json, alert_types_json, severity_hint, usage_count, created_by, created_at, updated_at
		FROM recommendation_library
		WHERE %s
		ORDER BY usage_count DESC, updated_at DESC, title ASC`, strings.Join(where, " AND "))

	rows, err := pool.Query(ctx, sqlStr, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	items := make([]RecommendationItem, 0, 32)
	for rows.Next() {
		var it RecommendationItem
		var tagsRaw, alertsRaw []byte
		if scanErr := rows.Scan(
			&it.ID, &it.Title, &it.Category, &it.Content,
			&tagsRaw, &alertsRaw, &it.SeverityHint, &it.UsageCount, &it.CreatedBy, &it.CreatedAt, &it.UpdatedAt,
		); scanErr != nil {
			return nil, nil, scanErr
		}
		_ = json.Unmarshal(tagsRaw, &it.Tags)
		_ = json.Unmarshal(alertsRaw, &it.AlertTypes)
		if it.Tags == nil {
			it.Tags = []string{}
		}
		if it.AlertTypes == nil {
			it.AlertTypes = []string{}
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	catRows, err := pool.Query(ctx, `SELECT DISTINCT category FROM recommendation_library WHERE TRIM(category) <> '' ORDER BY category ASC`)
	cats := []string{}
	if err == nil {
		defer catRows.Close()
		for catRows.Next() {
			var c string
			if catRows.Scan(&c) == nil && strings.TrimSpace(c) != "" {
				cats = append(cats, c)
			}
		}
	}
	return items, cats, nil
}

// GetRecommendation returns a single recommendation block by ID or nil if not found.
func GetRecommendation(ctx context.Context, pool *pgxpool.Pool, id string) (*RecommendationItem, error) {
	if pool == nil || strings.TrimSpace(id) == "" {
		return nil, nil
	}
	var it RecommendationItem
	var tagsRaw, alertsRaw []byte
	err := pool.QueryRow(ctx, `
		SELECT id, title, category, content, tags_json, alert_types_json, severity_hint, usage_count, created_by, created_at, updated_at
		FROM recommendation_library WHERE id = $1`, strings.TrimSpace(id)).Scan(
		&it.ID, &it.Title, &it.Category, &it.Content,
		&tagsRaw, &alertsRaw, &it.SeverityHint, &it.UsageCount, &it.CreatedBy, &it.CreatedAt, &it.UpdatedAt,
	)
	if err != nil {
		return nil, nil
	}
	_ = json.Unmarshal(tagsRaw, &it.Tags)
	_ = json.Unmarshal(alertsRaw, &it.AlertTypes)
	if it.Tags == nil {
		it.Tags = []string{}
	}
	if it.AlertTypes == nil {
		it.AlertTypes = []string{}
	}
	return &it, nil
}

// CreateRecommendation inserts a new recommendation block into the shared library.
func CreateRecommendation(ctx context.Context, pool *pgxpool.Pool, in RecommendationItem) (RecommendationItem, error) {
	if strings.TrimSpace(in.ID) == "" {
		in.ID = newRecommendationID()
	}
	in.Title = strings.TrimSpace(in.Title)
	in.Category = strings.TrimSpace(in.Category)
	if in.Category == "" {
		in.Category = "General"
	}
	in.Content = strings.TrimSpace(in.Content)
	in.Tags = normalizeStringSlice(in.Tags)
	in.AlertTypes = normalizeStringSlice(in.AlertTypes)
	in.SeverityHint = normalizeSeverityHint(in.SeverityHint)
	if strings.TrimSpace(in.CreatedBy) == "" {
		in.CreatedBy = "analyst"
	}
	tagsJSON, _ := json.Marshal(in.Tags)
	alertsJSON, _ := json.Marshal(in.AlertTypes)

	err := pool.QueryRow(ctx, `
		INSERT INTO recommendation_library (id, title, category, content, tags_json, alert_types_json, severity_hint, usage_count, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, $9, NOW(), NOW())
		RETURNING created_at, updated_at`,
		in.ID, in.Title, in.Category, in.Content, string(tagsJSON), string(alertsJSON), in.SeverityHint, in.UsageCount, in.CreatedBy,
	).Scan(&in.CreatedAt, &in.UpdatedAt)
	return in, err
}

// UpdateRecommendation updates an existing recommendation block by ID.
func UpdateRecommendation(ctx context.Context, pool *pgxpool.Pool, id string, in RecommendationItem) (*RecommendationItem, error) {
	in.Title = strings.TrimSpace(in.Title)
	in.Category = strings.TrimSpace(in.Category)
	if in.Category == "" {
		in.Category = "General"
	}
	in.Content = strings.TrimSpace(in.Content)
	in.Tags = normalizeStringSlice(in.Tags)
	in.AlertTypes = normalizeStringSlice(in.AlertTypes)
	in.SeverityHint = normalizeSeverityHint(in.SeverityHint)
	tagsJSON, _ := json.Marshal(in.Tags)
	alertsJSON, _ := json.Marshal(in.AlertTypes)

	tag, err := pool.Exec(ctx, `
		UPDATE recommendation_library
		SET title = $1, category = $2, content = $3, tags_json = $4::jsonb, alert_types_json = $5::jsonb, severity_hint = $6, updated_at = NOW()
		WHERE id = $7`,
		in.Title, in.Category, in.Content, string(tagsJSON), string(alertsJSON), in.SeverityHint, strings.TrimSpace(id),
	)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, nil
	}
	return GetRecommendation(ctx, pool, id)
}

// DeleteRecommendation deletes a recommendation block by ID. Returns true if a row was removed.
func DeleteRecommendation(ctx context.Context, pool *pgxpool.Pool, id string) (bool, error) {
	tag, err := pool.Exec(ctx, `DELETE FROM recommendation_library WHERE id = $1`, strings.TrimSpace(id))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// IncrementRecommendationUsage increments usage_count for the given library item IDs.
func IncrementRecommendationUsage(ctx context.Context, pool *pgxpool.Pool, ids []string) error {
	if pool == nil {
		return nil
	}
	clean := normalizeStringSlice(ids)
	if len(clean) == 0 {
		return nil
	}
	_, err := pool.Exec(ctx, `UPDATE recommendation_library SET usage_count = usage_count + 1, updated_at = NOW() WHERE id = ANY($1)`, clean)
	return err
}

// SuggestRecommendations scores and ranks library recommendations matching a case's context.
func SuggestRecommendations(items []RecommendationItem, caseName, ruleDesc, ruleGroup, severity, markdown string) []RecommendationItem {
	mdSlice := markdown
	if len(mdSlice) > 2500 {
		mdSlice = mdSlice[:2500]
	}
	haystack := strings.ToLower(strings.Join([]string{caseName, ruleDesc, ruleGroup, mdSlice}, " \n "))
	sevLower := strings.ToLower(strings.TrimSpace(severity))

	suggested := make([]RecommendationItem, 0, len(items))
	for _, item := range items {
		score := 0
		var reasons []string
		seenReason := map[string]bool{}
		addReason := func(r string) {
			k := strings.ToLower(r)
			if !seenReason[k] {
				seenReason[k] = true
				reasons = append(reasons, r)
			}
		}

		for _, at := range item.AlertTypes {
			tok := strings.ToLower(strings.TrimSpace(at))
			if tok != "" && strings.Contains(haystack, tok) {
				score += 12
				addReason("Tipe: " + at)
			}
		}
		for _, tag := range item.Tags {
			tok := strings.ToLower(strings.TrimSpace(tag))
			if len(tok) >= 2 && strings.Contains(haystack, tok) {
				score += 8
				addReason("Tag: " + tag)
			}
		}
		for _, part := range strings.FieldsFunc(item.Category, func(r rune) bool {
			return r == '/' || r == '&' || r == ' ' || r == ',' || r == '-'
		}) {
			p := strings.ToLower(strings.TrimSpace(part))
			if len(p) >= 3 && strings.Contains(haystack, p) {
				score += 6
				addReason("Kategori: " + item.Category)
				break
			}
		}
		if score > 0 && sevLower != "" && strings.EqualFold(item.SeverityHint, sevLower) {
			score += 4
			addReason("Severity: " + severity)
		}
		if score > 0 {
			tieBonus := item.UsageCount / 3
			if tieBonus > 5 {
				tieBonus = 5
			}
			score += tieBonus
			cloned := item
			cloned.MatchScore = score
			cloned.MatchReasons = reasons
			suggested = append(suggested, cloned)
		}
	}

	sort.SliceStable(suggested, func(i, j int) bool {
		if suggested[i].MatchScore != suggested[j].MatchScore {
			return suggested[i].MatchScore > suggested[j].MatchScore
		}
		if suggested[i].UsageCount != suggested[j].UsageCount {
			return suggested[i].UsageCount > suggested[j].UsageCount
		}
		return suggested[i].Title < suggested[j].Title
	})
	return suggested
}
