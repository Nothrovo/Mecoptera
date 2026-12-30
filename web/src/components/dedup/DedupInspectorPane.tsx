import {
  ArrowRight,
  CheckCircle2,
  Code2,
  Copy,
  FileInput,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { memo, useMemo, useState } from 'react';
import type { SocFeedClusterItem, SocFeedRawItem, SocFeedRawResponse } from '../../lib/api';
import { copyToClipboard } from '../../lib/clipboard';
import { useI18n } from '../../lib/i18n';

function priorityPillCls(p: string): string {
  switch ((p || '').toUpperCase()) {
    case 'P0':
      return 'bg-[var(--rose-bg)] text-[var(--rose)] border-[var(--rose-line)]';
    case 'P1':
      return 'bg-[var(--orange-bg)] text-[var(--orange)] border-[var(--orange-line)]';
    case 'P2':
      return 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]';
    default:
      return 'bg-[var(--sky-pill-bg)] text-[var(--sky-pill-ink)] border-[var(--sky-pill-line)]';
  }
}

function formatWIB(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toLocaleString('id-ID', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  })} WIB`;
}

function formatShortTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString('id-ID', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function looksLikeIP(val?: string): boolean {
  if (!val) return false;
  const s = val.trim();
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || s.includes(':');
}

function readNested(obj: unknown, path: string[]): string {
  let cur: unknown = obj;
  for (const key of path) {
    if (!cur || typeof cur !== 'object') return '';
    cur = (cur as Record<string, unknown>)[key];
  }
  if (cur === null || cur === undefined) return '';
  if (typeof cur === 'string') return cur.trim();
  if (typeof cur === 'number' || typeof cur === 'boolean') return String(cur);
  return '';
}

function extractSampleRow(item: SocFeedRawItem) {
  const norm = item.normalized ?? {};
  const raw = item.raw_payload ?? {};
  const time = formatShortTime(item.timestamp || readNested(raw, ['timestamp']) || item.ingested_at);
  const host =
    readNested(norm, ['host_name']) ||
    readNested(norm, ['target_host']) ||
    readNested(raw, ['agent', 'name']) ||
    readNested(raw, ['data', 'dstip']) ||
    '-';
  const endpoint =
    readNested(raw, ['data', 'url']) ||
    readNested(norm, ['url']) ||
    readNested(norm, ['request_path']) ||
    '';
  const method = readNested(raw, ['data', 'protocol']) || readNested(norm, ['http_method']) || '';
  const level = readNested(norm, ['rule_level']) || readNested(raw, ['rule', 'level']) || '';
  const summary =
    readNested(raw, ['rule', 'description']) ||
    readNested(norm, ['rule_description']) ||
    readNested(norm, ['message']) ||
    readNested(raw, ['full_log']) ||
    item.event_id;
  return {
    id: item.event_id,
    time,
    targetLabel: endpoint ? `${method ? `${method} ` : ''}${endpoint}` : host,
    levelLabel: level ? `Lvl ${level}` : '-',
    summary,
  };
}

type JsonMode = 'rep' | 'opensearch' | 'upstream';

export interface DedupInspectorPaneProps {
  cluster: SocFeedClusterItem | null;
  rawData?: SocFeedRawResponse;
  rawLoading: boolean;
  rawError: string | null;
  loadingToForm: boolean;
  onInspectIP: (ip: string) => void;
  onInspectRun: (runId: string) => void;
  onLoadSingle: (cluster: SocFeedClusterItem) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}

export const DedupInspectorPane = memo(function DedupInspectorPane({
  cluster,
  rawData,
  rawLoading,
  rawError,
  loadingToForm,
  onInspectIP,
  onInspectRun,
  onLoadSingle,
  onToast,
}: DedupInspectorPaneProps) {
  const { tx } = useI18n();
  const [activeTab, setActiveTab] = useState<'forensics' | 'json'>('forensics');
  const [jsonMode, setJsonMode] = useState<JsonMode>('rep');

  const sampleRows = useMemo(
    () => (rawData?.rawItems ?? []).slice(0, 6).map(extractSampleRow),
    [rawData?.rawItems],
  );

  // Default to Representative Event #1 so rendering huge clusters never freezes the browser.
  const { jsonText, sizeKB } = useMemo(() => {
    if (!rawData) return { jsonText: '', sizeKB: 0 };
    let payload: unknown;
    if (jsonMode === 'rep') {
      const hitsWrap = rawData.opensearchPayload as { hits?: { hits?: unknown[] } } | undefined;
      const firstHit = hitsWrap?.hits?.hits?.[0];
      payload = firstHit ?? rawData.rawItems?.[0] ?? rawData.opensearchPayload;
    } else if (jsonMode === 'opensearch') {
      payload = rawData.opensearchPayload;
    } else {
      payload = rawData.rawItems;
    }
    const text = JSON.stringify(payload, null, 2);
    return { jsonText: text, sizeKB: Math.max(0.1, Math.round((text.length / 1024) * 10) / 10) };
  }, [rawData, jsonMode]);

  if (!cluster) {
    return (
      <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-8 text-center space-y-2 shadow-[var(--shadow)]">
        <ShieldAlert className="w-7 h-7 text-[var(--muted)] mx-auto" aria-hidden="true" />
        <div className="text-sm font-semibold text-[var(--text)]">
          {tx('Pilih cluster di sebelah kiri', 'Select a cluster on the left')}
        </div>
        <p className="text-xs text-[var(--muted)]">
          {tx(
            'Detail forensik, sampel event aktual, dan Raw Wazuh JSON akan tampil di sini.',
            'Forensic details, live event samples, and Raw Wazuh JSON appear here.',
          )}
        </p>
      </div>
    );
  }

  const actorIsIP = looksLikeIP(cluster.actor);
  const categoryLabel =
    cluster.subcategory && cluster.subcategory.toLowerCase() !== 'general'
      ? cluster.subcategory
      : cluster.category || cluster.domain || '-';

  const handleCopyJson = async () => {
    if (!jsonText) {
      onToast('info', tx('Payload JSON sedang dimuat atau belum tersedia.', 'JSON payload is still loading or unavailable.'));
      return;
    }
    const ok = await copyToClipboard(jsonText);
    onToast(
      ok ? 'success' : 'error',
      ok ? tx('JSON disalin ke clipboard', 'JSON copied to clipboard') : tx('Gagal menyalin JSON', 'Failed to copy JSON'),
    );
  };

  return (
    <section className="rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] overflow-hidden shadow-[var(--shadow)] flex flex-col">
      {/* Inspector Header */}
      <div className="bg-[var(--surface-2)] border-b border-[var(--line)] px-4 sm:px-5 pt-4 pb-3 space-y-3">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              className={`px-2 py-0.5 rounded-full border font-mono-tabular text-[10.5px] font-semibold ${priorityPillCls(
                cluster.priority,
              )}`}
            >
              {cluster.priority}
            </span>
            {(cluster.ruleLevel ?? 0) > 0 && (
              <span className="px-2 py-0.5 rounded-full border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-mono-tabular text-[10.5px] font-semibold">
                Lvl {cluster.ruleLevel}
              </span>
            )}
            <span className="px-2 py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text-2)] text-[10.5px] font-semibold">
              {cluster.mecopteraTenant || cluster.tenantId}
            </span>
            <span className="px-2 py-0.5 rounded-full border border-[var(--line)] bg-[var(--control)] text-[var(--text-2)] font-mono-tabular text-[10px] font-semibold">
              {categoryLabel}
            </span>
            {cluster.alreadyPromoted && cluster.promotion?.runId && (
              <button
                type="button"
                onClick={() => onInspectRun(cluster.promotion!.runId)}
                className="px-2 py-0.5 rounded-full border border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)] font-mono-tabular text-[10.5px] font-semibold inline-flex items-center gap-1 hover:opacity-85"
              >
                <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                {cluster.promotion.ticketNumber || tx('Sudah Jadi Case', 'Promoted')}
              </button>
            )}
          </div>

          <h2 className="text-[16px] font-bold text-[var(--text)] leading-snug">
            {cluster.ruleDescription || cluster.actionTtp || categoryLabel}
          </h2>

          <p className="font-mono-tabular text-[11px] text-[var(--muted)] break-all">
            {cluster.aggregationId} · {cluster.eventCount.toLocaleString('id-ID')} raw events
            {cluster.ruleId ? ` · Rule #${cluster.ruleId}` : ''}
          </p>
        </div>

        {/* Action Bar: Tabs + Working CTAs */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div
            role="tablist"
            aria-label={tx('Tab inspeksi cluster', 'Cluster inspector tabs')}
            className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)]"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'forensics'}
              onClick={() => setActiveTab('forensics')}
              className={`relative h-[30px] px-3 rounded-md text-xs font-semibold transition-colors ${
                activeTab === 'forensics'
                  ? 'bg-[var(--surface-solid)] text-[var(--text)] border border-[var(--ws-accent-line)]'
                  : 'text-[var(--muted)] hover:text-[var(--text)] border border-transparent'
              }`}
            >
              {tx('Ringkasan', 'Summary')}
              {activeTab === 'forensics' && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-[var(--ws-accent)]"
                />
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'json'}
              onClick={() => setActiveTab('json')}
              className={`relative h-[30px] px-3 rounded-md text-xs font-semibold inline-flex items-center gap-1 transition-colors ${
                activeTab === 'json'
                  ? 'bg-[var(--surface-solid)] text-[var(--text)] border border-[var(--ws-accent-line)]'
                  : 'text-[var(--muted)] hover:text-[var(--text)] border border-transparent'
              }`}
            >
              <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Raw JSON ({cluster.eventCount.toLocaleString('id-ID')})</span>
              {activeTab === 'json' && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-[var(--ws-accent)]"
                />
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={!actorIsIP}
              title={
                actorIsIP
                  ? tx('Cari riwayat IP ini di Actor Search', 'Inspect IP in Actor Search')
                  : tx('Actor pada cluster ini bukan alamat IP', 'Cluster actor is not an IP address')
              }
              onClick={() => actorIsIP && onInspectIP(cluster.actor)}
              className="h-[32px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-[11.5px] font-semibold text-[var(--text-2)] inline-flex items-center gap-1 hover:bg-[var(--surface-hover)] disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <Search className="w-3.5 h-3.5" aria-hidden="true" />
              {tx('Cari Actor', 'Actor')}
            </button>
            <button
              type="button"
              disabled={!jsonText || rawLoading}
              onClick={() => void handleCopyJson()}
              className="h-[32px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-[11.5px] font-semibold text-[var(--text)] inline-flex items-center gap-1 hover:bg-[var(--surface-hover)] disabled:opacity-45"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              {tx('Salin JSON', 'Copy JSON')}
            </button>
            <button
              type="button"
              disabled={loadingToForm}
              onClick={() => onLoadSingle(cluster)}
              className="h-[32px] px-3 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-[11.5px] font-semibold inline-flex items-center gap-1 disabled:opacity-60"
            >
              <FileInput className="w-3.5 h-3.5" aria-hidden="true" />
              {loadingToForm ? tx('Memuat...', 'Loading...') : tx('Masuk Form', 'Load to Form')}
            </button>
          </div>
        </div>
      </div>

      {/* Inspector Body */}
      <div className="p-4 sm:p-5 space-y-4 flex-1">
        {activeTab === 'forensics' ? (
          <>
            {/* 2x3 Forensic KV Grid (100% real API fields) */}
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2.5">
              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-0.5 min-w-0">
                <div className="text-[10.5px] font-semibold text-[var(--muted)]">
                  {tx('Source IP (Actor)', 'Source IP (Actor)')}
                </div>
                {actorIsIP ? (
                  <button
                    type="button"
                    onClick={() => onInspectIP(cluster.actor)}
                    className="font-mono-tabular text-xs font-bold text-[var(--ws-accent-text)] hover:underline truncate block max-w-full"
                  >
                    {cluster.actor}
                  </button>
                ) : (
                  <div className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate">
                    {cluster.actor || '-'}
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-0.5 min-w-0">
                <div className="text-[10.5px] font-semibold text-[var(--muted)]">
                  {tx('Target Host', 'Target Host')}
                </div>
                <div
                  className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate"
                  title={cluster.target || undefined}
                >
                  {cluster.target || '-'}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-0.5 min-w-0">
                <div className="text-[10.5px] font-semibold text-[var(--muted)]">Rule ID &amp; Level</div>
                <div className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate">
                  {cluster.ruleId ? `#${cluster.ruleId}` : '-'}
                  {(cluster.ruleLevel ?? 0) > 0 ? ` · Lvl ${cluster.ruleLevel}` : ''}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-0.5 min-w-0">
                <div className="text-[10.5px] font-semibold text-[var(--muted)]">
                  {tx('Window Waktu', 'Time Window')}
                </div>
                <div className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate">
                  {formatWIB(cluster.windowEnd || cluster.windowStart)}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-0.5 min-w-0">
                <div className="text-[10.5px] font-semibold text-[var(--muted)]">
                  {tx('Confidence & Status', 'Confidence & Status')}
                </div>
                <div className="text-xs font-bold text-[var(--text)] truncate">
                  {cluster.confidenceScore > 0 ? `${Math.round(cluster.confidenceScore * 100)}%` : '-'} ·{' '}
                  {cluster.status || '-'}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-0.5 min-w-0">
                <div className="text-[10.5px] font-semibold text-[var(--muted)]">Activity / TTP</div>
                <div
                  className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate"
                  title={cluster.actionTtp || undefined}
                >
                  {cluster.actionTtp || '-'}
                </div>
              </div>
            </div>

            {/* Live Evidence Samples Table from rawQ */}
            <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] overflow-hidden">
              <div className="h-9 px-3.5 bg-[var(--surface-2)] border-b border-[var(--line)] flex items-center justify-between gap-2">
                <span className="text-[11.5px] font-bold text-[var(--text-2)]">
                  {tx('Sampel Event Ter-deduplikasi', 'Deduplicated Event Samples')}
                </span>
                <span className="font-mono-tabular text-[10.5px] text-[var(--muted)]">
                  {rawLoading
                    ? tx('Memuat...', 'Loading...')
                    : rawData
                      ? tx(
                          `Menampilkan ${sampleRows.length} dari ${rawData.total.toLocaleString('id-ID')}`,
                          `Showing ${sampleRows.length} of ${rawData.total.toLocaleString('id-ID')}`,
                        )
                      : '-'}
                </span>
              </div>

              {rawLoading ? (
                <div className="p-4 space-y-2">
                  {[0, 1, 2].map((i) => (
                    <div key={i} className="h-7 rounded bg-[var(--surface-2)] animate-pulse" />
                  ))}
                </div>
              ) : rawError ? (
                <div className="p-3.5 text-xs font-mono-tabular text-[var(--rose)] bg-[var(--rose-bg)]">
                  {rawError}
                </div>
              ) : sampleRows.length === 0 ? (
                <div className="p-4 text-xs text-[var(--muted)] text-center">
                  {tx(
                    'Belum ada sampel event tersedia dari Export API untuk cluster ini.',
                    'No event samples returned from Export API for this cluster.',
                  )}
                </div>
              ) : (
                <div className="divide-y divide-[var(--line)]">
                  {sampleRows.map((row) => (
                    <div
                      key={row.id}
                      className="px-3.5 py-2.5 flex flex-wrap sm:flex-nowrap items-center gap-2.5 text-[11px]"
                    >
                      <span className="font-mono-tabular text-[var(--muted)] shrink-0 w-[64px]">
                        {row.time}
                      </span>
                      <span
                        className="font-mono-tabular font-semibold text-[var(--ws-accent-text)] truncate sm:w-[170px] shrink-0"
                        title={row.targetLabel}
                      >
                        {row.targetLabel}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-[var(--control)] border border-[var(--line)] font-mono-tabular text-[10px] font-semibold text-[var(--text-2)] shrink-0">
                        {row.levelLabel}
                      </span>
                      <span className="text-[var(--text-2)] truncate flex-1 min-w-[140px]" title={row.summary}>
                        {row.summary}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Hint bar jumping directly to Raw JSON */}
            <div className="rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-[var(--text)]">
                {tx(
                  'Butuh payload JSON utuh untuk diverifikasi atau dipaste ke Antrian?',
                  'Need the full JSON payload to verify or inspect raw fields?',
                )}
              </span>
              <button
                type="button"
                onClick={() => setActiveTab('json')}
                className="h-[30px] px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--surface-solid)] text-[var(--ws-accent-text)] text-xs font-semibold inline-flex items-center gap-1 hover:bg-[var(--surface-hover)]"
              >
                <span>{tx('Buka Raw JSON', 'Open Raw JSON')}</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div
                role="group"
                aria-label={tx('Mode payload JSON', 'JSON payload mode')}
                className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)]"
              >
                {([
                  { key: 'rep' as const, label: tx('Representative Event #1', 'Representative Event #1') },
                  { key: 'opensearch' as const, label: 'OpenSearch (hits.hits)' },
                  { key: 'upstream' as const, label: 'DEDUP-02 Alerts' },
                ]).map((opt) => (
                  <button
                    key={opt.key}
                    type="button"
                    aria-pressed={jsonMode === opt.key}
                    onClick={() => setJsonMode(opt.key)}
                    className={`h-[28px] px-2.5 rounded-md text-[11px] font-semibold border transition-colors ${
                      jsonMode === opt.key
                        ? 'bg-[var(--surface-solid)] text-[var(--text)] border-[var(--ws-accent-line)]'
                        : 'text-[var(--muted)] hover:text-[var(--text)] border-transparent'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
              <span className="font-mono-tabular text-[11px] text-[var(--muted)]">
                {rawLoading ? tx('Memuat...', 'Loading...') : `${sizeKB} KB · ${cluster.eventCount.toLocaleString('id-ID')} events`}
              </span>
            </div>

            {rawLoading ? (
              <div className="h-[340px] rounded-xl bg-[#082F49] text-[#BAE6FD] flex items-center justify-center font-mono-tabular text-xs">
                {tx('Mengambil raw payload dari Export API...', 'Fetching raw payload from Export API...')}
              </div>
            ) : rawError ? (
              <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] p-4 text-xs font-mono-tabular text-[var(--rose)]">
                {rawError}
              </div>
            ) : (
              <pre className="max-h-[480px] overflow-auto rounded-xl border border-[#0C4A6E] bg-[#082F49] p-4 font-mono-tabular text-[11.5px] leading-relaxed text-[#E0F2FE] whitespace-pre-wrap break-words">
                {jsonText}
              </pre>
            )}
          </div>
        )}
      </div>
    </section>
  );
});
