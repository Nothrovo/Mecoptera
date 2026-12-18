const SEC7_HEADING_RE = /^\s*(?:#{1,4}\s*|\*\*\s*)?7\.\s+[^\n]*$/im;
const NEXT_SEC_OR_FOOTER_RE = /^\s*(?:(?:#{1,4}\s*|\*\*\s*)?8\.\s+\S|[—–-]{1,3}\s*end\s+of\s+document\s*[—–-]{1,3}|`[—–-]{1,3}\s*end\s+of\s+document\s*[—–-]{1,3}`)/im;
const END_OF_DOC_RE = /^\s*(?:[—–-]{1,3}\s*end\s+of\s+document\s*[—–-]{1,3}|`[—–-]{1,3}\s*end\s+of\s+document\s*[—–-]{1,3}`)/im;

function locateSection7Bounds(md: string): {
  found: boolean;
  start: number;
  end: number;
  headingLine: string;
  body: string;
} {
  const normalized = md.replace(/\r\n/g, '\n');
  const headMatch = SEC7_HEADING_RE.exec(normalized);
  if (!headMatch) {
    return {
      found: false,
      start: -1,
      end: -1,
      headingLine: '**7. REKOMENDASI & TINDAKAN PERBAIKAN**',
      body: '',
    };
  }
  const start = headMatch.index;
  const headingLine = headMatch[0].trim();
  const afterHeadingIdx = start + headMatch[0].length;
  const rest = normalized.slice(afterHeadingIdx);
  const nextMatch = NEXT_SEC_OR_FOOTER_RE.exec(rest);
  const end = nextMatch ? afterHeadingIdx + nextMatch.index : normalized.length;
  const body = normalized.slice(afterHeadingIdx, end);
  return { found: true, start, end, headingLine, body };
}

/** Extracts clean recommendation items from Section 7 of an ACAD CSIRT Markdown report. */
export function parseSection7Recommendations(md: string): string[] {
  if (!md || !md.trim()) return [];
  const { found, body } = locateSection7Bounds(md);
  if (!found || !body.trim()) return [];

  const items: string[] = [];
  const lines = body.split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    // Parse Markdown table rows: | 1 | Recommendation text |
    if (line.startsWith('|')) {
      const cols = line
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .split('|')
        .map((c) => c.trim());
      if (cols.length >= 2) {
        const first = cols[0].toLowerCase();
        const second = cols.slice(1).join(' | ').trim();
        // Skip header ("No." / "Tindakan Rekomendasi") & separator ("-----")
        if (
          first === 'no' ||
          first === 'no.' ||
          /^[-:\s]+$/.test(cols[0]) ||
          /^[-:\s]+$/.test(second) ||
          second.toLowerCase() === 'tindakan rekomendasi'
        ) {
          continue;
        }
        if (second) {
          items.push(second.replace(/\\\|/g, '|'));
        }
      }
      continue;
    }

    // Fallback: numbered or bulleted list inside Section 7
    const listMatch = line.match(/^(?:\d+[.)]\s+|[-*]\s+)(.+)$/);
    if (listMatch && listMatch[1].trim()) {
      items.push(listMatch[1].trim());
    }
  }

  return items;
}

/** Replaces (or inserts) Section 7 with a clean numbered ACAD CSIRT Markdown recommendation table. */
export function replaceSection7Recommendations(md: string, items: string[]): string {
  const cleanItems = items.map((s) => s.trim()).filter(Boolean);
  const normalized = md.replace(/\r\n/g, '\n');
  const bounds = locateSection7Bounds(normalized);

  const tableRows =
    cleanItems.length > 0
      ? cleanItems.map((txt, idx) => `| ${idx + 1} | ${txt.replace(/\r?\n+/g, ' ').replace(/\|/g, '/')} |`).join('\n')
      : '| 1 | - |';

  const block = [bounds.headingLine, '', '| No. | Tindakan Rekomendasi |', '| ----- | ----- |', tableRows, ''].join(
    '\n',
  );

  if (bounds.found) {
    const before = normalized.slice(0, bounds.start).replace(/\s*$/, '');
    const after = normalized.slice(bounds.end).replace(/^\s*/, '');
    if (!before) return `${block}\n${after}`.trimEnd();
    if (!after) return `${before}\n\n${block}`.trimEnd();
    return `${before}\n\n${block}\n${after}`.trimEnd();
  }

  // If Section 7 heading is absent, insert right before Section 8 or end-of-document footer.
  const insertMatch = NEXT_SEC_OR_FOOTER_RE.exec(normalized) || END_OF_DOC_RE.exec(normalized);
  if (insertMatch) {
    const before = normalized.slice(0, insertMatch.index).replace(/\s*$/, '');
    const after = normalized.slice(insertMatch.index).replace(/^\s*/, '');
    return `${before}\n\n${block}\n${after}`.trimEnd();
  }

  return `${normalized.trimEnd()}\n\n${block}`.trimEnd();
}
