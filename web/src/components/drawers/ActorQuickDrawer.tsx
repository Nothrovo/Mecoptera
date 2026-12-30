import { useQuery } from '@tanstack/react-query';
import { Globe2, ShieldAlert } from 'lucide-react';
import { searchActor } from '../../lib/api';
import { EmptyState, SeverityBadge, SlideDrawer, StatusPill } from '../ui/Primitives';

export function ActorQuickDrawer({
  ipQuery,
  onClose,
}: {
  ipQuery: string | null;
  onClose: () => void;
}) {
  const q = useQuery({
    queryKey: ['actor-quick', ipQuery],
    queryFn: () => searchActor({ q: ipQuery! }),
    enabled: Boolean(ipQuery),
  });

  const data = q.data;

  return (
    <SlideDrawer
      open={Boolean(ipQuery)}
      onClose={onClose}
      title={`Actor Intelligence: ${ipQuery ?? ''}`}
      subtitle="Riwayat kasus Mecoptera + Plecoptera CTI"
      resizable
      minWidth={520}
      maxWidth={1280}
      maxViewportRatio={0.88}
      defaultWidth={600}
      storageKey="mecoptera.drawer.actorQuick.w"
    >
      {q.isLoading && <div className="text-xs text-[var(--muted)]">Memuat intelijen IP...</div>}
      {q.isError && (
        <div className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] p-3 text-xs text-[var(--rose)]">
          {q.error instanceof Error ? q.error.message : 'Gagal memuat profil IP'}
        </div>
      )}

      {data && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3">
              <div className="text-xs text-[var(--muted)]">AbuseIP Score</div>
              <div className="text-lg font-bold font-mono-tabular text-[var(--text)]">
                {data.intel ? `${data.intel.score}%` : '-'}
              </div>
              <div className="text-xs font-mono-tabular text-[var(--muted)]">
                {data.intel?.reputationSource ?? 'N/A'}
              </div>
            </div>
            <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3">
              <div className="text-xs text-[var(--muted)]">Negara / ASN</div>
              <div className="text-sm font-bold text-[var(--text)] truncate">
                {data.intel?.country ?? 'Unknown'}
              </div>
              <div className="text-xs font-mono-tabular text-[var(--muted)] truncate">
                {data.intel?.asn ?? '-'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3">
            <div className="flex items-center gap-2 text-xs">
              <Globe2 className="w-4 h-4 text-[var(--ws-accent-text)]" />
              <span>
                <strong>{data.summary.uniqueCases}</strong> case unik ·{' '}
                <strong>{data.summary.totalMatches}</strong> kecocokan
              </span>
            </div>
            {data.intel && (
              <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono-tabular">
                <span className="px-2 py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--surface)] font-semibold uppercase text-[var(--text-2)]">
                  {data.intel.isAllowlisted ? 'allowlisted' : data.intel.verdict || data.intel.reputationSource}
                </span>
                {typeof data.intel.confidence === 'number' && data.intel.confidence > 0 && (
                  <span className="text-[var(--muted)]">{Math.round(data.intel.confidence * 100)}% conf</span>
                )}
              </div>
            )}
          </div>

          {data.intel &&
            ((data.intel.openPorts && data.intel.openPorts.length > 0) ||
              data.intel.isTor ||
              data.intel.isScanner ||
              (data.intel.providerFeeds && Object.keys(data.intel.providerFeeds).length > 0)) && (
              <div className="rounded-lg border border-[var(--line)] bg-[var(--surface)] p-3 space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs font-bold text-[var(--text-2)] mr-1">Plecoptera CTI</span>
                  {data.intel.isTor && (
                    <span className="px-1.5 py-0.5 rounded border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-[10px] font-semibold">
                      Tor
                    </span>
                  )}
                  {data.intel.isScanner && (
                    <span className="px-1.5 py-0.5 rounded border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] text-[10px] font-semibold">
                      Scanner
                    </span>
                  )}
                  {data.intel.openPorts && data.intel.openPorts.length > 0 && (
                    <span className="px-1.5 py-0.5 rounded border border-[var(--line)] bg-[var(--surface-2)] font-mono-tabular text-[10px] text-[var(--text-2)]">
                      Ports: {data.intel.openPorts.slice(0, 8).join(', ')}
                    </span>
                  )}
                </div>
                {data.intel.providerFeeds && Object.keys(data.intel.providerFeeds).length > 0 && (
                  <div className="space-y-1.5">
                    {Object.entries(data.intel.providerFeeds).map(([provider, feed]) => (
                      <div
                        key={provider}
                        className="flex items-start justify-between gap-2 text-[11px] border-t border-[var(--line)] pt-1.5 first:border-t-0 first:pt-0"
                      >
                        <span className="font-mono-tabular font-semibold text-[var(--text)] shrink-0">
                          {provider}
                        </span>
                        <span className="text-[var(--muted)] text-right break-words">
                          {feed.summary || feed.verdictHint || feed.status}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

          {data.matches.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert className="w-5 h-5" />}
              title="Belum ada riwayat di Mecoptera"
              description="IP ini belum tercatat di case_indicators."
            />
          ) : (
            <div className="space-y-2">
              <div className="text-xs font-bold text-[var(--text-2)]">Case Terkait</div>
              {data.matches.map((m) => (
                <div
                  key={m.indicatorId}
                  className="rounded-lg border border-[var(--line)] p-3 bg-[var(--surface)] space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tabular text-xs font-semibold text-[var(--ws-accent-text)]">
                      {m.ticketNumber || m.historyEntryId || `#${m.indicatorId}`}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <SeverityBadge severity={m.severity} />
                      <StatusPill status={m.classification} label={m.classification || '-'} />
                    </div>
                  </div>
                  <div className="text-xs font-medium text-[var(--text)]">
                    {m.caseName || m.ruleDescription || '-'}
                  </div>
                  <div className="flex items-center justify-between text-xs font-mono-tabular text-[var(--muted)]">
                    <span>
                      {m.workspace.toUpperCase()} · {m.tenant || '-'} · IRIS #{m.irisCaseId || '-'}
                    </span>
                    <span>{new Date(m.seenAt).toLocaleString('id-ID')}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </SlideDrawer>
  );
}
