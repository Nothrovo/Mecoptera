import { Copy, Eye, RefreshCw, Shield } from 'lucide-react';
import { useState } from 'react';
import { copyToClipboard } from '../../lib/clipboard';
import { getHistory, type ActorSearchResponse, type HistoryEntry } from '../../lib/api';
import { EmptyState, SafeMarkdown, SectionCard, SeverityBadge, SlideDrawer, StatusPill } from '../ui/Primitives';
import { MecopteraIcon } from '../ui/BrandIcons';

function verdictBadgeClass(verdict?: string) {
  switch ((verdict || '').toLowerCase()) {
    case 'malicious':
      return 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]';
    case 'suspicious':
      return 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]';
    case 'benign':
      return 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]';
    default:
      return 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--muted)]';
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

      {/* Top 4 Reputation & Context Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-xl bg-[var(--surface)] border border-[var(--line)] p-4 shadow-[var(--shadow)]">
          <div className="text-xs text-[var(--muted)]">Abuse Score</div>
          <div className="text-2xl font-bold font-mono-tabular text-[var(--text)] mt-1">
            {data?.intel ? `${data.intel.score}%` : '-'}
          </div>
          <div className="text-xs font-mono-tabular text-[var(--muted)] mt-0.5">
            Sumber: {data?.intel?.reputationSource ?? (data ? 'CIDR / N/A' : '-')}
          </div>
        </div>

        <div className="rounded-xl bg-[var(--surface)] border border-[var(--line)] p-4 shadow-[var(--shadow)]">
          <div className="text-xs text-[var(--muted)]">Negara &amp; ASN / ISP</div>
          <div className="text-lg font-bold text-[var(--text)] mt-1 truncate">{data?.intel?.country ?? '-'}</div>
          <div className="text-xs font-mono-tabular text-[var(--muted)] truncate mt-0.5">
            {data?.intel?.isp || data?.intel?.asn || data?.normalized || '-'}
          </div>
        </div>

        <div className="rounded-xl bg-[var(--surface)] border border-[var(--line)] p-4 shadow-[var(--shadow)]">
          <div className="text-xs text-[var(--muted)] flex items-center gap-1.5">
            <MecopteraIcon className="w-3.5 h-3.5 text-[var(--ws-accent-text)] shrink-0" />
            <span>Kemunculan di Mecoptera</span>
          </div>
          <div className="text-2xl font-bold font-mono-tabular text-[var(--text)] mt-1">
            {data?.summary.uniqueCases ?? 0} Case
          </div>
          <div className="text-xs text-[var(--muted)] mt-0.5">
            {data?.summary.totalMatches ?? 0} hit · {data?.summary.tenantsSeen.length ?? 0} tenant
          </div>
        </div>

        <div className="rounded-xl bg-[var(--surface)] border border-[var(--line)] p-4 shadow-[var(--shadow)] flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs text-[var(--muted)] flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 text-[var(--ws-accent-text)] shrink-0" />
              <span>Verdict Plecoptera</span>
            </div>
            {data?.intel?.cacheHit && (
              <span className="text-[10px] font-mono-tabular px-1.5 py-0.5 rounded bg-[var(--surface-2)] border border-[var(--line)] text-[var(--muted)]">
                cache
              </span>
            )}
          </div>
          {data?.intel ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span
                  className={`inline-flex items-center px-2 py-0.5 rounded-full border text-xs font-bold uppercase ${verdictBadgeClass(
                    data.intel.isAllowlisted ? 'benign' : data.intel.verdict,
                  )}`}
                >
                  {data.intel.isAllowlisted ? 'allowlisted' : data.intel.verdict || 'unknown'}
                </span>
                {typeof data.intel.confidence === 'number' && data.intel.confidence > 0 && (
                  <span className="text-xs font-mono-tabular text-[var(--muted)]">
                    {Math.round(data.intel.confidence * 100)}% conf
                  </span>
                )}
              </div>
              {onRefreshIntel && data.queryType !== 'cidr' && !data.intel.isPrivate && (
                <button
                  type="button"
                  disabled={isRefreshing}
                  onClick={onRefreshIntel}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold text-[var(--text-2)] disabled:opacity-60"
                >
                  <RefreshCw className={`w-3 h-3 ${isRefreshing ? 'animate-spin' : ''}`} />
                  {isRefreshing ? 'Refreshing...' : 'Refresh Intel'}
                </button>
              )}
            </div>
          ) : (
            <span className="text-xs text-[var(--muted)]">
              {data ? 'Tersedia untuk query IP spesifik' : 'Tersedia setelah pencarian IP'}
            </span>
          )}
        </div>
      </div>

      {/* Inline Multi-Provider Intelligence Panel (Plecoptera CTI) */}
      {data?.intel &&
        (data.intel.isTor ||
          data.intel.isScanner ||
          data.intel.isAllowlisted ||
          (data.intel.openPorts && data.intel.openPorts.length > 0) ||
          (data.intel.tags && data.intel.tags.length > 0) ||
          (data.intel.providerFeeds && Object.keys(data.intel.providerFeeds).length > 0)) && (
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4 shadow-[var(--shadow)] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-bold uppercase tracking-wider text-[var(--text-2)]">
                Intelijen Multi-Provider (Plecoptera CTI)
              </div>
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
                  <span className="px-2 py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[11px] text-[var(--text-2)]">
                    Ports: {data.intel.openPorts.slice(0, 12).join(', ')}
                    {data.intel.openPorts.length > 12 ? ` +${data.intel.openPorts.length - 12}` : ''}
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
            </div>

            {data.intel.providerFeeds && Object.keys(data.intel.providerFeeds).length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2.5">
                {Object.entries(data.intel.providerFeeds).map(([provider, feed]) => (
                  <div
                    key={provider}
                    className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tabular text-xs font-bold text-[var(--text)] truncate">
                        {provider}
                      </span>
                      <span
                        className={`text-[10px] font-mono-tabular px-1.5 py-0.5 rounded border uppercase ${verdictBadgeClass(
                          feed.verdictHint || (feed.status === 'matched' ? '' : 'unknown'),
                        )}`}
                      >
                        {feed.verdictHint || feed.status || 'n/a'}
                      </span>
                    </div>
                    <div className="text-[11px] text-[var(--muted)] leading-snug break-words">
                      {feed.summary || feed.status || '-'}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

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
