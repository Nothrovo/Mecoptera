import {
  ArrowRight,
  CheckCircle2,
  Code2,
  Copy,
  FileInput,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { memo, useEffect, useMemo, useState } from 'react';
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

function formatConfidence(score: number): string {
  if (!score || score <= 0) return '-';
  const pct = score > 1 ? Math.round(score) : Math.round(score * 100);
  return `${Math.min(100, Math.max(0, pct))}%`;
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

function extractSampleRow(item: SocFeedRawItem, fallbackActor: string, fallbackTarget: string) {
  const norm = item.normalized ?? {};
  const raw = item.raw_payload ?? {};
  const timeISO = item.timestamp || readNested(raw, ['timestamp']) || readNested(raw, ['_source', 'timestamp']) || item.ingested_at;

  const srcIP =
    readNested(raw, ['data', 'srcip']) ||
    readNested(raw, ['_source', 'data', 'srcip']) ||
    readNested(raw, ['data', 'src_ip']) ||
    readNested(raw, ['_source', 'data', 'src_ip']) ||
    readNested(raw, ['source', 'ip']) ||
    readNested(raw, ['_source', 'source', 'ip']) ||
    readNested(norm, ['svo_data', 'source', 'ip']) ||
    readNested(norm, ['source_ip']) ||
    readNested(norm, ['src_ip']) ||
    fallbackActor ||
    '-';

  const targetHost =
    readNested(raw, ['agent', 'name']) ||
    readNested(raw, ['_source', 'agent', 'name']) ||
    readNested(norm, ['svo_data', 'agent', 'name']) ||
    readNested(norm, ['host_name']) ||
    readNested(norm, ['target_host']) ||
    fallbackTarget ||
    '-';

  const level =
    readNested(norm, ['rule_level']) ||
    readNested(raw, ['rule', 'level']) ||
    readNested(raw, ['_source', 'rule', 'level']) ||
    '';

  const fullLog =
    (typeof raw === 'string' && raw.trim() ? raw.trim() : '') ||
    readNested(raw, ['full_log']) ||
    readNested(raw, ['_source', 'full_log']) ||
    readNested(norm, ['full_log']) ||
    readNested(norm, ['svo_data', 'message']) ||
    readNested(norm, ['message']) ||
    readNested(raw, ['rule', 'description']) ||
    readNested(raw, ['_source', 'rule', 'description']) ||
    readNested(norm, ['rule_description']) ||
    item.event_id;

  return {
    id: item.event_id,
    timeTooltip: formatWIB(timeISO),
    srcIP,
    targetHost,
    levelLabel: level ? `Lvl ${level}` : '-',
    fullLog,
  };
}

type JsonMode = 'rep' | 'opensearch' | 'upstream';

const SAMPLE_PAGE_SIZE = 3;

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
  const [samplePage, setSamplePage] = useState(0);

  useEffect(() => {
    setSamplePage(0);
  }, [cluster?.aggregationId]);

  const allSampleRows = useMemo(
    () =>
      (rawData?.rawItems ?? []).map((item) =>
        extractSampleRow(item, cluster?.actor ?? '', cluster?.target ?? ''),
      ),
    [rawData?.rawItems, cluster?.actor, cluster?.target],
  );

  const totalSamplePages = Math.max(1, Math.ceil(allSampleRows.length / SAMPLE_PAGE_SIZE));
  const safeSamplePage = Math.min(samplePage, totalSamplePages - 1);
  const visibleSamples = useMemo(
    () =>
      allSampleRows.slice(
        safeSamplePage * SAMPLE_PAGE_SIZE,
        safeSamplePage * SAMPLE_PAGE_SIZE + SAMPLE_PAGE_SIZE,
      ),
    [allSampleRows, safeSamplePage],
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
      <div className="glass-card rounded-xl [contain:layout_style_paint] p-8 text-center flex flex-col items-center justify-center gap-2 lg:h-[clamp(560px,calc(100dvh-235px),720px)]">
        <ShieldAlert className="w-7 h-7 text-[var(--muted)]" aria-hidden="true" />
        <div className="text-sm font-semibold text-[var(--text)]">
          {tx('Pilih cluster di sebelah kiri', 'Select a cluster on the left')}
        </div>
        <p className="text-xs text-[var(--muted)] max-w-sm">
          {tx(
            'Detail forensik, sampel event aktual dengan full log, dan Raw Wazuh JSON akan tampil di sini.',
            'Forensic details, live event samples with full logs, and Raw Wazuh JSON appear here.',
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
    <section className="glass-card rounded-xl [contain:layout_style_paint] overflow-hidden flex flex-col lg:h-[clamp(560px,calc(100dvh-235px),720px)]">
      {/* Inspector Header (fixed) */}
      <div className="shrink-0 bg-[var(--surface-2)] border-b border-[var(--line)] px-4 sm:px-5 pt-3.5 pb-3 space-y-2.5">
        <div className="space-y-1 min-w-0">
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
            {cluster.excluded && (
              <span
                title={cluster.excludedBy?.join(', ') || tx('Cocok dengan rule Exclude DQL', 'Matches Exclude DQL rule')}
                className="px-2 py-0.5 rounded-full border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] font-mono-tabular text-[10px] font-semibold"
              >
                Excluded
              </span>
            )}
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

          <h2 className="text-[15.5px] font-bold text-[var(--text)] leading-snug line-clamp-2">
            {cluster.ruleDescription || cluster.actionTtp || categoryLabel}
          </h2>

          <p className="font-mono-tabular text-[11px] text-[var(--muted)] truncate">
            {cluster.aggregationId} · {cluster.eventCount.toLocaleString('id-ID')} raw events
            {cluster.ruleId ? ` · Rule #${cluster.ruleId}` : ''}
          </p>
        </div>

        {/* Action Bar: Tabs + Working CTAs */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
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
              className={`relative h-[28px] px-3 rounded-md text-xs font-semibold transition-colors ${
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
              className={`relative h-[28px] px-3 rounded-md text-xs font-semibold inline-flex items-center gap-1 transition-colors ${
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
              className="h-[30px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-[11.5px] font-semibold text-[var(--text-2)] inline-flex items-center gap-1 hover:bg-[var(--surface-hover)] disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <Search className="w-3.5 h-3.5" aria-hidden="true" />
              {tx('Cari Actor', 'Actor')}
            </button>
            <button
              type="button"
              disabled={!jsonText || rawLoading}
              onClick={() => void handleCopyJson()}
              className="h-[30px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-[11.5px] font-semibold text-[var(--text)] inline-flex items-center gap-1 hover:bg-[var(--surface-hover)] disabled:opacity-45"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              {tx('Salin JSON', 'Copy JSON')}
            </button>
            <button
              type="button"
              disabled={loadingToForm}
              onClick={() => onLoadSingle(cluster)}
              className="h-[30px] px-3 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-[11.5px] font-semibold inline-flex items-center gap-1 disabled:opacity-60"
            >
              <FileInput className="w-3.5 h-3.5" aria-hidden="true" />
              {loadingToForm ? tx('Memuat...', 'Loading...') : tx('Masuk Form', 'Load to Form')}
            </button>
          </div>
        </div>
      </div>

      {/* Inspector Body (flex-1 internal scroll so outer height stays strictly locked) */}
      <div className="flex-1 min-h-0 flex flex-col p-4 gap-3 overflow-hidden">
        {activeTab === 'forensics' ? (
          <>
            {/* 2x3 Forensic KV Grid */}
            <div className="shrink-0 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2">
              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 space-y-0.5 min-w-0">
                <div className="text-[10px] font-semibold text-[var(--muted)]">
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

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 space-y-0.5 min-w-0">
                <div className="text-[10px] font-semibold text-[var(--muted)]">
                  {tx('Target Host', 'Target Host')}
                </div>
                <div
                  className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate"
                  title={cluster.target || undefined}
                >
                  {cluster.target || '-'}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 space-y-0.5 min-w-0">
                <div className="text-[10px] font-semibold text-[var(--muted)]">Rule ID &amp; Level</div>
                <div className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate">
                  {cluster.ruleId ? `#${cluster.ruleId}` : '-'}
                  {(cluster.ruleLevel ?? 0) > 0 ? ` · Lvl ${cluster.ruleLevel}` : ''}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 space-y-0.5 min-w-0">
                <div className="text-[10px] font-semibold text-[var(--muted)]">
                  {tx('Window Waktu', 'Time Window')}
                </div>
                <div className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate">
                  {formatWIB(cluster.windowEnd || cluster.windowStart)}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 space-y-0.5 min-w-0">
                <div className="text-[10px] font-semibold text-[var(--muted)]">
                  {tx('Confidence & Status', 'Confidence & Status')}
                </div>
                <div className="text-xs font-bold text-[var(--text)] truncate">
                  {formatConfidence(cluster.confidenceScore)} · {cluster.status || '-'}
                </div>
              </div>

              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 space-y-0.5 min-w-0">
                <div className="text-[10px] font-semibold text-[var(--muted)]">Activity / TTP</div>
                <div
                  className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate"
                  title={cluster.actionTtp || undefined}
                >
                  {cluster.actionTtp || '-'}
                </div>
              </div>
            </div>

            {/* Live Evidence Samples (Full Log + Source IP + Pagination) */}
            <div className="flex-1 min-h-0 rounded-xl border border-[var(--line)] bg-[var(--surface)] overflow-hidden flex flex-col">
              <div className="shrink-0 h-9 px-3.5 bg-[var(--surface-2)] border-b border-[var(--line)] flex items-center justify-between gap-2">
                <span className="text-[11.5px] font-bold text-[var(--text-2)]">
                  {tx('Sampel Event (Full Log & IP Penyebab)', 'Event Samples (Full Log & Source IP)')}
                </span>
                <span className="font-mono-tabular text-[10.5px] text-[var(--muted)]">
                  {rawLoading
                    ? tx('Memuat...', 'Loading...')
                    : rawData
                      ? tx(
                          `${allSampleRows.length} sampel dari ${rawData.total.toLocaleString('id-ID')}`,
                          `${allSampleRows.length} samples of ${rawData.total.toLocaleString('id-ID')}`,
                        )
                      : '-'}
                </span>
              </div>

              <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-[var(--line)]">
                {rawLoading ? (
                  <div className="p-4 space-y-2.5">
                    {[0, 1].map((i) => (
                      <div key={i} className="h-20 rounded-lg bg-[var(--surface-2)] animate-pulse" />
                    ))}
                  </div>
                ) : rawError ? (
                  <div className="p-3.5 text-xs font-mono-tabular text-[var(--rose)] bg-[var(--rose-bg)]">
                    {rawError}
                  </div>
                ) : visibleSamples.length === 0 ? (
                  <div className="p-6 text-xs text-[var(--muted)] text-center">
                    {tx(
                      'Belum ada sampel event tersedia dari Export API untuk cluster ini.',
                      'No event samples returned from Export API for this cluster.',
                    )}
                  </div>
                ) : (
                  visibleSamples.map((row) => {
                    const ipClickable = looksLikeIP(row.srcIP);
                    return (
                      <div key={row.id} className="px-3.5 py-2.5 space-y-1.5" title={row.timeTooltip}>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                            <span className="text-[10px] font-semibold uppercase tracking-wide text-[var(--muted)]">
                              IP
                            </span>
                            {ipClickable ? (
                              <button
                                type="button"
                                onClick={() => onInspectIP(row.srcIP)}
                                className="px-2 py-0.5 rounded bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] font-mono-tabular text-[11px] font-bold text-[var(--ws-accent-text)] hover:underline"
                              >
                                {row.srcIP}
                              </button>
                            ) : (
                              <span className="px-2 py-0.5 rounded bg-[var(--control)] border border-[var(--line)] font-mono-tabular text-[11px] font-semibold text-[var(--text)]">
                                {row.srcIP}
                              </span>
                            )}
                            <span className="text-[var(--muted)]">→</span>
                            <span className="font-mono-tabular text-[11px] text-[var(--text-2)] truncate max-w-[200px]" title={row.targetHost}>
                              {row.targetHost}
                            </span>
                          </div>
                          <span className="px-1.5 py-0.5 rounded bg-[var(--control)] border border-[var(--line)] font-mono-tabular text-[10px] font-semibold text-[var(--text-2)] shrink-0">
                            {row.levelLabel}
                          </span>
                        </div>
                        <pre className="whitespace-pre-wrap break-all font-mono-tabular text-[11px] leading-relaxed text-[var(--text-2)] bg-[var(--surface-2)] rounded-md px-2.5 py-2 border border-[var(--line)] m-0">
                          {row.fullLog}
                        </pre>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Sample Pagination Footer */}
              <div className="shrink-0 border-t border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-1.5 flex items-center justify-between text-[11px]">
                <span className="text-[var(--muted)] font-mono-tabular">
                  {tx('Hal', 'Page')} {safeSamplePage + 1} / {totalSamplePages}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={safeSamplePage === 0}
                    onClick={() => setSamplePage((p) => Math.max(0, p - 1))}
                    className="h-[26px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-semibold disabled:opacity-40"
                  >
                    {tx('Sebelumnya', 'Prev')}
                  </button>
                  <button
                    type="button"
                    disabled={safeSamplePage + 1 >= totalSamplePages}
                    onClick={() => setSamplePage((p) => Math.min(totalSamplePages - 1, p + 1))}
                    className="h-[26px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-semibold disabled:opacity-40"
                  >
                    {tx('Berikutnya', 'Next')}
                  </button>
                </div>
              </div>
            </div>

            {/* Subtle footer action jumping directly to Raw JSON */}
            <div className="shrink-0 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] px-3 py-2 flex items-center justify-between gap-2">
              <span className="text-[11.5px] text-[var(--text)] truncate">
                {tx('Lihat payload JSON lengkap atau OpenSearch hits?', 'Inspect full JSON payload or OpenSearch hits?')}
              </span>
              <button
                type="button"
                onClick={() => setActiveTab('json')}
                className="shrink-0 h-[28px] px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--surface-solid)] text-[var(--ws-accent-text)] text-[11.5px] font-semibold inline-flex items-center gap-1 hover:bg-[var(--surface-hover)]"
              >
                <span>{tx('Raw JSON', 'Raw JSON')}</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </>
        ) : (
          <div className="flex-1 min-h-0 flex flex-col gap-2.5">
            <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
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
                    className={`h-[26px] px-2.5 rounded-md text-[11px] font-semibold border transition-colors ${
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
              <div className="flex-1 min-h-0 rounded-xl bg-[#082F49] text-[#BAE6FD] flex items-center justify-center font-mono-tabular text-xs">
                {tx('Mengambil raw payload dari Export API...', 'Fetching raw payload from Export API...')}
              </div>
            ) : rawError ? (
              <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] p-4 text-xs font-mono-tabular text-[var(--rose)]">
                {rawError}
              </div>
            ) : (
              <pre className="flex-1 min-h-0 overflow-auto rounded-xl border border-[#0C4A6E] bg-[#082F49] p-4 font-mono-tabular text-[11.5px] leading-relaxed text-[#E0F2FE] whitespace-pre-wrap break-words m-0">
                {jsonText}
              </pre>
            )}
          </div>
        )}
      </div>
    </section>
  );
});
