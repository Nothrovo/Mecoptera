package pipeline

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HETSHI-PLAY/diptera/internal/ai"
)

// ReportSectionSpec describes one selectable section of an ACAD CSIRT report.
type ReportSectionSpec struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// CanonicalReportSections lists all selectable sections in document order.
var CanonicalReportSections = []ReportSectionSpec{
	{ID: "header", Label: "Header Metadata"},
	{ID: "sec1", Label: "1. Ringkasan Insiden"},
	{ID: "sec2", Label: "2. Detail Alert"},
	{ID: "sec3", Label: "3. Kronologi Investigasi"},
	{ID: "sec4", Label: "4. Indikator (IoA & IoC)"},
	{ID: "sec5", Label: "5. Analisis Teknis"},
	{ID: "sec6", Label: "6. Dampak Bisnis (CIA)"},
	{ID: "sec7", Label: "7. Rekomendasi & Perbaikan"},
	{ID: "sec8", Label: "8. Kesimpulan"},
}

// ReportSections holds a parsed ACAD CSIRT report split into discrete sections.
type ReportSections struct {
	Order    []string          // Present section IDs in canonical order
	Sections map[string]string // Section ID -> exact raw Markdown text (including heading)
	Footer   string            // Trailing end-of-document footer preserved verbatim
}

var (
	sectionHeadingLineRe = regexp.MustCompile(`^\s*(?:#{1,4}\s*|\*\*\s*)?([1-8])\.\s+\S`)
	endOfDocLineRe       = regexp.MustCompile(`(?i)^\s*(?:[—–-]{1,3}\s*end\s+of\s+document\s*[—–-]{1,3}|` + "`" + `[—–-]{1,3}\s*end\s+of\s+document\s*[—–-]{1,3}` + "`" + `)\s*$`)
	sectionBlockTagRe    = regexp.MustCompile(`(?s)<<<SECTION:([a-z0-9_]+)>>>\s*(.*?)\s*<<<END_SECTION:[a-z0-9_]+>>>`)
	outerMarkdownFenceRe = regexp.MustCompile("(?s)^```(?:markdown|md)?\\s*\\n([\\s\\S]*?)\\n```\\s*$")
)

// NormalizeSectionIDs validates, deduplicates, and sorts requested section IDs in canonical order.
func NormalizeSectionIDs(raw []string) []string {
	wanted := make(map[string]bool, len(raw))
	for _, s := range raw {
		id := strings.ToLower(strings.TrimSpace(s))
		if id != "" {
			wanted[id] = true
		}
	}
	var out []string
	for _, spec := range CanonicalReportSections {
		if wanted[spec.ID] {
			out = append(out, spec.ID)
		}
	}
	return out
}

// SectionLabel returns a human-readable Indonesian label for a canonical section ID.
func SectionLabel(id string) string {
	for _, spec := range CanonicalReportSections {
		if spec.ID == id {
			return spec.Label
		}
	}
	return id
}

// SplitReportSections splits an ACAD CSIRT Markdown report into header, sec1..sec8, and trailing footer.
func SplitReportSections(md string) ReportSections {
	normalized := strings.ReplaceAll(md, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	res := ReportSections{
		Sections: map[string]string{},
	}

	// Detect trailing end-of-document footer line so sec8 edits never accidentally drop it.
	footerStart := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		if endOfDocLineRe.MatchString(trimmed) {
			footerStart = i
			res.Footer = strings.TrimSpace(strings.Join(lines[i:], "\n"))
		}
		break
	}
	bodyLines := lines[:footerStart]

	currentID := "header"
	var currentBuf []string
	seen := map[string]bool{}
	flush := func() {
		text := strings.TrimSpace(strings.Join(currentBuf, "\n"))
		if text == "" {
			return
		}
		if prev, exists := res.Sections[currentID]; exists {
			res.Sections[currentID] = prev + "\n\n" + text
		} else {
			res.Sections[currentID] = text
			if !seen[currentID] {
				seen[currentID] = true
				res.Order = append(res.Order, currentID)
			}
		}
	}

	for _, line := range bodyLines {
		if m := sectionHeadingLineRe.FindStringSubmatch(line); len(m) == 2 {
			// Guard against numbered list items inside Section 7 or other sections:
			// only treat as a top-level section heading if it looks like an uppercase/bold/heading section title
			// AND we haven't already passed that section number.
			secNum := m[1]
			candidateID := "sec" + secNum
			if isLikelyTopSectionHeading(line) && !seen[candidateID] && candidateID != currentID {
				flush()
				currentID = candidateID
				currentBuf = []string{line}
				continue
			}
		}
		currentBuf = append(currentBuf, line)
	}
	flush()

	return res
}

func isLikelyTopSectionHeading(line string) bool {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "**") {
		return true
	}
	// Plain uppercase heading like "1. RINGKASAN INSIDEN"
	upper := strings.ToUpper(trimmed)
	return trimmed == upper && len(trimmed) >= 6
}

// Reassemble joins all sections in canonical order plus the trailing footer.
func (r ReportSections) Reassemble() string {
	var parts []string
	emitted := map[string]bool{}
	for _, spec := range CanonicalReportSections {
		if txt, ok := r.Sections[spec.ID]; ok && strings.TrimSpace(txt) != "" {
			parts = append(parts, strings.TrimSpace(txt))
			emitted[spec.ID] = true
		}
	}
	for _, id := range r.Order {
		if emitted[id] {
			continue
		}
		if txt := strings.TrimSpace(r.Sections[id]); txt != "" {
			parts = append(parts, txt)
		}
	}
	out := strings.Join(parts, "\n\n")
	if strings.TrimSpace(r.Footer) != "" {
		out += "\n\n" + strings.TrimSpace(r.Footer)
	}
	return strings.TrimSpace(out)
}

// ExtractCompactFactualReference builds a compact (~1-2 KB) read-only factual summary
// from the report's header, Section 2, and top Section 4 IoCs so AI stays grounded when revising individual sections.
func ExtractCompactFactualReference(doc ReportSections) string {
	var b strings.Builder

	if hdr := strings.TrimSpace(doc.Sections["header"]); hdr != "" {
		b.WriteString("=== RINGKASAN HEADER ===\n")
		b.WriteString(truncateStr(hdr, 650))
		b.WriteString("\n\n")
	}

	if sec2 := strings.TrimSpace(doc.Sections["sec2"]); sec2 != "" {
		b.WriteString("=== RINGKASAN FAKTA DETAIL ALERT (READ-ONLY) ===\n")
		for _, line := range strings.Split(sec2, "\n") {
			t := strings.TrimSpace(line)
			if !strings.HasPrefix(t, "|") || strings.Contains(t, "---") {
				continue
			}
			// Keep each table row concise (cap very long IP/Endpoint rows to 220 chars for reference only)
			b.WriteString(truncateStr(t, 220))
			b.WriteByte('\n')
			if b.Len() >= 1650 {
				break
			}
		}
		b.WriteByte('\n')
	}

	if sec4 := strings.TrimSpace(doc.Sections["sec4"]); sec4 != "" && b.Len() < 1950 {
		b.WriteString("=== TOP INDIKATOR IoC (SAMPEL REFERENSI) ===\n")
		iocRows := 0
		for _, line := range strings.Split(sec4, "\n") {
			t := strings.TrimSpace(line)
			if !strings.HasPrefix(t, "|") || strings.Contains(t, "---") {
				continue
			}
			if strings.HasPrefix(t, "| IPv4") || strings.HasPrefix(t, "| IPv6") || strings.HasPrefix(t, "| Hash") {
				b.WriteString(truncateStr(t, 160))
				b.WriteByte('\n')
				iocRows++
				if iocRows >= 6 || b.Len() >= 2150 {
					break
				}
			}
		}
	}

	return strings.TrimSpace(truncateStr(b.String(), 2200))
}

// BuildSelectedSectionsPayload wraps only the chosen sections with explicit delimiters for targeted AI revision.
func BuildSelectedSectionsPayload(doc ReportSections, selected []string) (string, []string) {
	var b strings.Builder
	var present []string
	for _, id := range selected {
		txt, ok := doc.Sections[id]
		if !ok || strings.TrimSpace(txt) == "" {
			continue
		}
		present = append(present, id)
		b.WriteString(fmt.Sprintf("<<<SECTION:%s>>>\n%s\n<<<END_SECTION:%s>>>\n\n", id, strings.TrimSpace(txt), id))
	}
	return strings.TrimSpace(b.String()), present
}

// ParseAndSpliceRevisedSections extracts revised section blocks from AI output and splices them back
// into the original document while keeping every unselected section 100% verbatim.
func ParseAndSpliceRevisedSections(doc ReportSections, selected []string, aiRaw string) (string, int, error) {
	cleaned := strings.TrimSpace(ai.StripThinkTags(aiRaw))
	if m := outerMarkdownFenceRe.FindStringSubmatch(cleaned); len(m) == 2 {
		cleaned = strings.TrimSpace(m[1])
	}
	if cleaned == "" {
		return "", 0, fmt.Errorf("output revisi AI kosong")
	}

	allowed := make(map[string]bool, len(selected))
	for _, id := range selected {
		allowed[id] = true
	}

	updated := ReportSections{
		Order:    append([]string(nil), doc.Order...),
		Sections: make(map[string]string, len(doc.Sections)),
		Footer:   doc.Footer,
	}
	for k, v := range doc.Sections {
		updated.Sections[k] = v
	}

	matches := sectionBlockTagRe.FindAllStringSubmatch(cleaned, -1)
	replaced := 0
	for _, m := range matches {
		id := strings.ToLower(strings.TrimSpace(m[1]))
		body := strings.TrimSpace(m[2])
		if !allowed[id] || body == "" {
			continue
		}
		updated.Sections[id] = body
		replaced++
	}

	// Graceful fallback if only 1 section was requested and the model omitted <<<SECTION:...>>> wrappers
	if replaced == 0 && len(selected) == 1 {
		onlyID := selected[0]
		if !strings.Contains(cleaned, "<<<SECTION:") {
			updated.Sections[onlyID] = cleaned
			replaced = 1
		}
	}

	if replaced == 0 {
		return "", 0, fmt.Errorf("output revisi AI tidak memuat blok seksi yang diminta (<<<SECTION:...>>>)")
	}

	return updated.Reassemble(), replaced, nil
}
