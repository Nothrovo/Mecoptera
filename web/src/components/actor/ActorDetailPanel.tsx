import { Copy, Eye, RefreshCw, Shield } from 'lucide-react';
import { useState } from 'react';
import { copyToClipboard } from '../../lib/clipboard';
import { getHistory, type ActorSearchResponse, type HistoryEntry } from '../../lib/api';
import { EmptyState, SafeMarkdown, SectionCard, SeverityBadge, SlideDrawer, StatusPill } from '../ui/Primitives';

function verdictBadgeClass(verdict?: string) {
  switch ((verdict || '').toLowerCase()) {
    case 'malicious':
      return 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]';
    case 'suspicious':
      return 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]';
    case 'benign':
    case 'allowlisted':
    case 'clean':
    case 'matched':
      return 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]';
    case 'rate_limited':
      return 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]';
    default:
      return 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--muted)]';
  }
}

function providerDotClass(status?: string, verdictHint?: string) {
  const key = (verdictHint || status || '').toLowerCase();
  if (key === 'malicious') return 'bg-[var(--rose)]';
  if (key === 'suspicious' || key === 'rate_limited') return 'bg-[var(--amber)]';
  if (key === 'matched' || key === 'benign' || key === 'clean') return 'bg-[var(--green)]';
  return 'bg-[var(--muted)]';
}

function providerTextClass(status?: string, verdictHint?: string) {
  const key = (verdictHint || status || '').toLowerCase();
  if (key === 'malicious') return 'text-[var(--rose)]';
  if (key === 'suspicious' || key === 'rate_limited') return 'text-[var(--amber)]';
  if (key === 'matched' || key === 'benign' || key === 'clean') return 'text-[var(--green)]';
  return 'text-[var(--muted)]';
}

function formatSourceLabel(src?: string) {
  switch ((src || '').toLowerCase()) {
    case 'plecoptera':
      return 'Threat Intel';
    case 'allowlisted':
      return 'Allowlisted';
    case 'cdn_edge':
      return 'CDN Edge';
    case 'private':
      return 'Internal / RFC-1918';
    case 'abuseipdb':
      return 'AbuseIPDB';
    case 'virustotal':
      return 'VirusTotal';
    case 'fallback':
      return 'Fallback';
    default:
      return src || '-';
  }
}

export function ActorDetailPanel({
  data,
  isLoading,
  isError,
  error,
  isRefreshing,
  onRefreshIntel,
  onInspectRun,
  onToast,
}: {
  data?: ActorSearchResponse;
  isLoading?: boolean;
  isError?: boolean;
  error?: unknown;
  isRefreshing?: boolean;
  onRefreshIntel?: () => void;
  onInspectRun: (runId: string) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const [previewCase, setPreviewCase] = useState<HistoryEntry | null>(null);

  const openCaseReport = async (historyId?: string) => {
    if (!historyId) return;
    try {
      const entry = await getHistory(historyId);
      setPreviewCase(entry);
    } catch (e) {
      onToast('error', (e as Error).message);
    }
  };

  if (isLoading) {
    return (
      <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-8 text-center text-xs font-mono-tabular text-[var(--muted)]">
        Memuat detail lengkap dan korelasi riwayat aktor...
      </div>
    );
  }

  const analytics = data?.analytics;
  const maxTimeline = Math.max(1, ...(analytics?.timeline ?? []).map((pt) => pt.count));
  const maxTactic = Math.max(1, ...(analytics?.attackTactics ?? []).map((t) => t.count));
  const previewMD = previewCase?.data?.reportMarkdown ?? previewCase?.data?.markdown ?? '';

  return (
    <div className="space-y-4">
      {isError && (
        <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] p-4 text-xs text-[var(--rose)]">
          {error instanceof Error ? error.message : 'Query IP tidak valid'}
        </div>
      )}

      {/* Unified Threat Intelligence Hero Card (1 card, zero nested boxes) */}
      <section className="rounded-xl bg-[var(--surface)] border border-[var(--line)] shadow-[var(--shadow)] overflow-hidden">
        <div className="p-4 flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0 flex-1">
            {/* Score + bar */}
            <div className="flex flex-col items-start shrink-0 min-w-[82px]">
              <div className="flex items-baseline gap-0.5">
                <span
                  className={`text-2xl font-bold font-mono-tabular tracking-tight ${
                    !data?.intel
                      ? 'text-[var(--muted)]'
                      : data.intel.isAllowlisted
                        ? 'text-[var(--green)]'
                        : data.intel.score >= 70
                          ? 'text-[var(--rose)]'
                          : data.intel.score >= 30
                            ? 'text-[var(--amber)]'
                            : 'text-[var(--text)]'
                  }`}
                >
                  {data?.intel ? data.intel.score : '-'}
                </span>
                {data?.intel && <span className="text-xs font-mono-tabular text-[var(--muted)]">%</span>}
              </div>
              <div className="w-full h-1.5 rounded-full bg-[var(--line)] overflow-hidden mt-1">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    !data?.intel
                      ? 'bg-[var(--muted)]'
                      : data.intel.isAllowlisted
                        ? 'bg-[var(--green)]'
                        : data.intel.score >= 70
                          ? 'bg-[var(--rose)]'
                          : data.intel.score >= 30
                            ? 'bg-[var(--amber)]'
                            : 'bg-[var(--green)]'
                  }`}
                  style={{ width: `${data?.intel ? Math.min(100, Math.max(0, data.intel.score)) : 0}%` }}
                />
              </div>
              <span className="text-[11px] text-[var(--muted)] mt-1 truncate max-w-[110px]">
                {data?.intel ? formatSourceLabel(data.intel.reputationSource) : data ? 'CIDR / N/A' : 'Abuse Score'}
              </span>
            </div>

            <div className="h-12 w-px bg-[var(--line)] hidden sm:block shrink-0" />

            {/* 3 crisp columns: Verdict, Geo/Network, Mecoptera history */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-x-6 gap-y-3 flex-1 min-w-0">
              <div className="min-w-0">
                <div className="text-xs text-[var(--muted)]">Verdict</div>
                {data?.intel ? (
                  <div className="flex flex-wrap items-center gap-1.5 mt-1">
                    <span
                      className={`inline-flex items-center px-2 py-0.5 rounded-full border text-xs font-semibold uppercase tracking-wide ${verdictBadgeClass(
                        data.intel.isAllowlisted ? 'allowlisted' : data.intel.verdict,
                      )}`}
                    >
                      {data.intel.isAllowlisted ? 'allowlisted' : data.intel.verdict || 'unknown'}
                    </span>
                    {typeof data.intel.confidence === 'number' && data.intel.confidence > 0 && (
                      <span className="text-xs font-mono-tabular text-[var(--muted)]">
                        {Math.round(data.intel.confidence * 100)}% conf
                      </span>
                    )}
                    {data.intel.cacheHit && (
                      <span className="text-[11px] font-mono-tabular px-1.5 py-0.2 rounded bg-[var(--surface-2)] border border-[var(--line)] text-[var(--muted)]">
                        cache
                      </span>
                    )}
                  </div>
                ) : (
                  <div className="text-xs text-[var(--muted)] mt-1">
                    {data ? 'Khusus IP spesifik' : '-'}
                  </div>
                )}
              </div>

              <div className="min-w-0">
                <div className="text-xs text-[var(--muted)]">Negara &amp; Jaringan</div>
                <div className="text-sm font-semibold text-[var(--text)] truncate mt-1">
                  {data?.intel
                    ? [data.intel.country, data.intel.isp || data.intel.asn].filter((x) => x && x !== 'N/A').join(' · ') || '-'
                    : '-'}
                </div>
                <div className="text-xs font-mono-tabular text-[var(--muted)] truncate">
                  {data?.intel?.asn && data.intel.asn !== 'N/A' && data.intel.asn !== data.intel.isp
                    ? data.intel.asn
                    : data?.normalized || '-'}
                </div>
              </div>

              <div className="min-w-0">
                <div className="text-xs text-[var(--muted)]">Riwayat Mecoptera</div>
                <div className="text-sm font-semibold font-mono-tabular text-[var(--text)] mt-1">
                  {data?.summary.uniqueCases ?? 0} Case
                </div>
                <div className="text-xs text-[var(--muted)] truncate">
                  {data?.summary.totalMatches ?? 0} hit · {data?.summary.tenantsSeen.length ?? 0} tenant
                </div>
              </div>
            </div>
          </div>

          {onRefreshIntel && data?.intel && data.queryType !== 'cidr' && !data.intel.isPrivate && (
            <button
              type="button"
              disabled={isRefreshing}
              onClick={onRefreshIntel}
              className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)] disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              <span>{isRefreshing ? 'Refreshing...' : 'Refresh'}</span>
            </button>
          )}
        </div>

        {/* Inline Provider Signals & Metadata Strip (same card, hairline divider, zero nested boxes) */}
        {data?.intel &&
          (data.intel.isTor ||
            data.intel.isScanner ||
            data.intel.isAllowlisted ||
            (data.intel.openPorts && data.intel.openPorts.length > 0) ||
            (data.intel.tags && data.intel.tags.length > 0) ||
            (data.intel.providerFeeds && Object.keys(data.intel.providerFeeds).length > 0)) && (
            <div className="px-4 py-3 border-t border-[var(--line)] bg-[var(--surface-2)]/50 space-y-2.5">
              {data.intel.providerFeeds && Object.keys(data.intel.providerFeeds).length > 0 && (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-x-5 gap-y-2 text-xs">
                  {Object.entries(data.intel.providerFeeds).map(([provider, feed]) => {
                    const label = feed.verdictHint || feed.status || 'n/a';
                    return (
                      <div key={provider} className="flex items-start gap-2 min-w-0">
                        <span
                          className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${providerDotClass(
                            feed.status,
                            feed.verdictHint,
                          )}`}
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="font-mono-tabular font-semibold text-[var(--text)] truncate">
                              {provider}
                            </span>
                            <span
                              className={`text-[11px] font-mono-tabular uppercase ${providerTextClass(
                                feed.status,
                                feed.verdictHint,
                              )}`}
                            >
                              {label}
                            </span>
                          </div>
                          <div className="text-[11px] text-[var(--muted)] truncate" title={feed.summary || feed.status || '-'}>
                            {feed.summary || feed.status || '-'}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--line)]/70">
                <div className="flex flex-wrap items-center gap-1.5">
                  {data.intel.isAllowlisted && (
                    <span className="px-2 py-0.5 rounded-full border border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)] text-[11px] font-semibold">
                      Allowlisted
                    </span>
                  )}
                  {data.intel.isTor && (
                    <span className="px-2 py-0.5 rounded-full border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-[11px] font-semibold">
                      Tor Exit
                    </span>
                  )}
                  {data.intel.isScanner && (
                    <span className="px-2 py-0.5 rounded-full border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] text-[11px] font-semibold">
                      Scanner
                    </span>
                  )}
                  {data.intel.openPorts && data.intel.openPorts.length > 0 && (
                    <span className="px-2 py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular text-[11px] text-[var(--text-2)]">
                      ports: {data.intel.openPorts.slice(0, 10).join(', ')}
                      {data.intel.openPorts.length > 10 ? ` +${data.intel.openPorts.length - 10}` : ''}
                    </span>
                  )}
                  {(data.intel.tags ?? []).slice(0, 6).map((t) => (
                    <span
                      key={t}
                      className="px-2 py-0.5 rounded-full border border-[var(--line)] bg-[var(--control)] font-mono-tabular text-[11px] text-[var(--muted)]"
                    >
                      {t}
                    </span>
                  ))}
                </div>
                <span className="text-[11px] text-[var(--muted)]">
                  Sumber: Enrichment Platform
                </span>
              </div>
            </div>
          )}
      </section>

      {/* Intent & Target Summary + Behavioral Chips */}
      <div className="rounded-xl border border-[var(--ws-accent-line)] bg-[var(--surface)] p-4 shadow-[var(--shadow)] space-y-2.5">
        <div className="text-xs font-bold uppercase tracking-wider text-[var(--ws-accent-text)]">
          Ringkasan Perilaku &amp; Target Aktor
        </div>
        {analytics ? (
          <>
            <p className="text-sm text-[var(--text)]">{analytics.intentSummary}</p>
            {(analytics.targetHosts.length > 0 || analytics.endpointsTargeted.length > 0) && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                {analytics.targetHosts.slice(0, 5).map((h) => (
                  <span
                    key={h}
                    className="px-2.5 py-1 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] font-mono-tabular text-xs text-[var(--text-2)]"
                  >
                    Host: {h}
                  </span>
                ))}
                {analytics.endpointsTargeted.slice(0, 5).map((ep) => (
                  <span
                    key={ep}
                    className="px-2.5 py-1 rounded-lg bg-[var(--amber-bg)] border border-[var(--amber-line)] font-mono-tabular text-xs text-[var(--amber)]"
                  >
                    {ep}
                  </span>
                ))}
              </div>
            )}
          </>
        ) : (
          <p className="text-xs text-[var(--muted)]">
            Masukkan IP atau subnet CIDR lalu klik Cari Actor untuk melihat ringkasan perilaku aktor.
          </p>
        )}
      </div>

      {/* 3-Card Attack Analytics Visual Diagrams */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <SectionCard title="Siapa yang Diserang (Tenant)">
          {(analytics?.targetTenants.length ?? 0) === 0 ? (
            <div className="text-xs text-[var(--muted)] py-6 text-center">Belum ada distribusi tenant</div>
          ) : (
            <div className="space-y-3">
              {analytics!.targetTenants.map((t) => (
                <div key={t.tenant} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[var(--text)]">{t.tenant}</span>
                    <span className="font-mono-tabular text-[var(--muted)]">
                      {t.count} ({t.pct}%)
                    </span>
                  </div>
                  <div className="h-2.5 rounded-full bg-[var(--control)] overflow-hidden">
                    <div className="h-full bg-[var(--ws-accent)] rounded-full" style={{ width: `${Math.max(6, t.pct)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>

        <SectionCard title="Taktik & Pola Serangan">
          {(analytics?.attackTactics.length ?? 0) === 0 ? (
            <div className="text-xs text-[var(--muted)] py-6 text-center">Belum ada taktik terklasifikasi</div>
          ) : (
            <div className="space-y-3">
              {analytics!.attackTactics.map((tac) => (
                <div key={tac.name} className="space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-[var(--text)] truncate">{tac.name}</span>
                    <span className="font-mono-tabular font-bold text-[var(--text)] shrink-0">{tac.count}</span>
                  </div>
                  <div className="h-2 rounded-full bg-[var(--control)] overflow-hidden">
                    <div
                      className="h-full bg-[var(--amber)] rounded-full"
                      style={{ width: `${Math.max(8, Math.round((tac.count / maxTactic) * 100))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>

        <SectionCard title="Timeline & Rule Dominan">
          <div className="space-y-4">
            {(analytics?.timeline.length ?? 0) > 0 ? (
              <div>
                <div className="flex items-end gap-1.5 h-24 pt-2 border-b border-[var(--line)]">
                  {analytics!.timeline.slice(-14).map((pt) => {
                    const hPct = Math.max(14, Math.round((pt.count / maxTimeline) * 100));
                    return (
                      <div
                        key={pt.date}
                        title={`${pt.date}: ${pt.count} hit`}
                        className="flex-1 flex flex-col items-center justify-end h-full"
                      >
                        <div
                          className="w-full rounded-t bg-[var(--primary-bg)] min-w-[8px]"
                          style={{ height: `${hPct}%` }}
                        />
                      </div>
                    );
                  })}
                </div>
                <div className="flex justify-between text-xs font-mono-tabular text-[var(--muted)] mt-1">
                  <span>{analytics!.timeline[0]?.date}</span>
                  <span>{analytics!.timeline[analytics!.timeline.length - 1]?.date}</span>
                </div>
              </div>
            ) : (
              <div className="text-xs text-[var(--muted)] py-6 text-center">Belum ada grafik timeline</div>
            )}

            {(analytics?.topRules.length ?? 0) > 0 && (
              <div className="space-y-1.5 pt-1 border-t border-[var(--line)]">
                <div className="text-xs font-semibold text-[var(--text-2)]">Rule Paling Sering Terpicu</div>
                {analytics!.topRules.slice(0, 4).map((r) => (
                  <div key={r.name} className="flex items-center justify-between gap-2 text-xs">
                    <span className="text-[var(--text)] truncate">{r.name}</span>
                    <span className="font-mono-tabular font-bold text-[var(--ws-accent-text)] shrink-0">
                      {r.count}x
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </SectionCard>
      </div>

      {/* Case History Table */}
      <SectionCard
        noPadding
        title={`Case Terkait (${data?.matches.length ?? 0})`}
        subtitle="Klik baris untuk membaca isi laporan case secara penuh"
      >
        {!data || data.matches.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Shield className="w-5 h-5" />}
              title={data ? 'Tidak ada kecocokan case' : 'Belum ada data pencarian'}
              description={
                data
                  ? 'IP/subnet ini belum tercatat pada kasus di Mecoptera.'
                  : 'Masukkan satu atau beberapa alamat IP / CIDR di atas lalu tekan Cari Actor.'
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs border-collapse">
              <thead>
                <tr className="border-b border-[var(--line)] bg-[var(--surface-2)] text-left text-[var(--muted)]">
                  <th className="py-3 px-4">Tiket / IRIS</th>
                  <th className="py-3 px-3">IP &amp; Subnet</th>
                  <th className="py-3 px-3">Tenant</th>
                  <th className="py-3 px-3">Nama Case / Rule</th>
                  <th className="py-3 px-3">Severity</th>
                  <th className="py-3 px-3">Klasifikasi</th>
                  <th className="py-3 px-4">Waktu (WIB)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {data.matches.map((m) => (
                  <tr
                    key={m.indicatorId}
                    onClick={() => void openCaseReport(m.historyEntryId || m.runId)}
                    className="hover:bg-[var(--surface-hover)] cursor-pointer"
                  >
                    <td className="py-2.5 px-4 font-mono-tabular whitespace-nowrap">
                      <div className="font-semibold text-[var(--ws-accent-text)]">{m.ticketNumber || '-'}</div>
                      <div className="text-xs text-[var(--muted)]">
                        IRIS #{m.irisCaseId ? m.irisCaseId.replace(/^#/, '') : '-'}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono-tabular whitespace-nowrap">
                      <div>{m.ipAddress}</div>
                      <div className="text-xs text-[var(--muted)]">{m.subnet24 || '-'}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono-tabular uppercase">
                      {m.workspace} · {m.tenant || '-'}
                    </td>
                    <td className="py-2.5 px-3 max-w-xs truncate">{m.caseName || m.ruleDescription || '-'}</td>
                    <td className="py-2.5 px-3">
                      <SeverityBadge severity={m.severity} />
                    </td>
                    <td className="py-2.5 px-3">
                      <StatusPill status={m.classification} label={m.classification || '-'} />
                    </td>
                    <td className="py-2.5 px-4 font-mono-tabular text-xs text-[var(--muted)] whitespace-nowrap">
                      {new Date(m.seenAt).toLocaleString('id-ID')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Case Markdown Preview Drawer */}
      <SlideDrawer
        open={Boolean(previewCase)}
        onClose={() => setPreviewCase(null)}
        title={previewCase?.caseName || 'Detail Case'}
        subtitle={
          previewCase
            ? `${previewCase.ticketNumber || previewCase.id} · IRIS #${previewCase.irisCaseId ? previewCase.irisCaseId.replace(/^#/, '') : '-'}`
            : undefined
        }
        wide
        resizable
        minWidth={520}
        maxWidth={1280}
        maxViewportRatio={0.88}
        defaultWidth={768}
        storageKey="mecoptera.drawer.actorCase.w"
      >
        {previewCase && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[var(--line)]">
              <SeverityBadge severity={previewCase.severity} />
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    void copyToClipboard(previewMD).then((ok) =>
                      onToast(ok ? 'success' : 'error', ok ? 'Markdown disalin' : 'Gagal menyalin ke clipboard'),
                    );
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-medium"
                >
                  <Copy className="w-3.5 h-3.5" />
                  Salin MD
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPreviewCase(null);
                    onInspectRun(previewCase.id);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-medium"
                >
                  <Eye className="w-3.5 h-3.5" />
                  Inspeksi Step
                </button>
              </div>
            </div>
            <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-4">
              <SafeMarkdown markdown={previewMD} />
            </div>
          </div>
        )}
      </SlideDrawer>
    </div>
  );
}
