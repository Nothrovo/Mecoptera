import { useMutation, useQueryClient } from '@tanstack/react-query';
import { AlertCircle, CheckCheck, ChevronDown, ChevronUp, ExternalLink, X } from 'lucide-react';
import { useState } from 'react';
import { completeRejection, type RejectionItem } from '../../lib/api';
import { useI18n } from '../../lib/i18n';

export function rejectionDismissToken(r: Pick<RejectionItem, 'id' | 'updatedAt'>): string {
  return `${r.id}:${r.updatedAt || ''}`;
}

export function RejectionBanner({
  items,
  dismissedTokens,
  onDismissTokens,
  onOpenApproval,
  onToast,
}: {
  items: RejectionItem[];
  dismissedTokens: ReadonlySet<string>;
  onDismissTokens: (tokens: string[]) => void;
  onOpenApproval?: (approvalId: string, workspace?: string) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const qc = useQueryClient();
  const { tx } = useI18n();
  const [expanded, setExpanded] = useState(false);
  const [resolvingIds, setResolvingIds] = useState<string[]>([]);

  const visibleItems = items.filter((r) => !dismissedTokens.has(rejectionDismissToken(r)));

  const invalidateRejections = () => {
    void qc.invalidateQueries({ queryKey: ['rejections'] });
    void qc.invalidateQueries({ queryKey: ['approvals'] });
  };

  const singleMut = useMutation({
    mutationFn: async (id: string) => {
      setResolvingIds((prev) => (prev.includes(id) ? prev : [...prev, id]));
      try {
        await completeRejection(id);
      } finally {
        setResolvingIds((prev) => prev.filter((x) => x !== id));
      }
    },
    onSuccess: () => {
      invalidateRejections();
      onToast('success', tx('Notifikasi penolakan ditandai selesai', 'Rejection notification marked as resolved'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal update penolakan', 'Failed to update rejection')),
  });

  const bulkMut = useMutation({
    mutationFn: async (ids: string[]) => {
      await Promise.all(ids.map((id) => completeRejection(id)));
    },
    onSuccess: (_data, ids) => {
      setExpanded(false);
      invalidateRejections();
      onToast('success', tx(`${ids.length} notifikasi penolakan ditandai selesai`, `${ids.length} rejection notifications marked as resolved`));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal menyelesaikan semua penolakan', 'Failed to resolve all rejections')),
  });

  if (visibleItems.length === 0) return null;

  const getReason = (r: RejectionItem) => r.data?.reason || tx('Alasan tidak dicatat', 'No reason recorded');
  const getReviewer = (r: RejectionItem) => r.decidedBy || r.completedByName || 'Reviewer';
  const hideVisible = () => onDismissTokens(visibleItems.map(rejectionDismissToken));
  const hideLabel = tx('Sembunyikan notifikasi penolakan', 'Hide rejection notification');
  const hideTitle = tx('Sembunyikan sementara (tidak menandai selesai)', 'Hide temporarily (does not mark resolved)');

  if (visibleItems.length === 1) {
    const r = visibleItems[0];
    const busy = resolvingIds.includes(r.id);
    return (
      <div
        role="region"
        aria-label={tx('Notifikasi penolakan approval', 'Approval rejection notifications')}
        className="pointer-events-auto rounded-xl border border-[var(--rose-line)] bg-[var(--surface-solid)] px-3.5 py-3 shadow-[0_12px_32px_rgba(244,63,94,0.16)] space-y-2"
      >
        <div className="flex items-start gap-2 text-xs">
          <AlertCircle className="w-4 h-4 text-[var(--rose)] shrink-0 mt-0.5" />
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="font-bold text-[13px] text-[var(--rose)] leading-snug">
              {tx('Approval ditolak', 'Approval rejected')} [{r.workspace.toUpperCase()}]
            </div>
            <div className="font-semibold text-[var(--text)] line-clamp-2">
              {r.caseName || r.tenant || r.id}
            </div>
            <div className="text-[var(--text-2)] line-clamp-2">
              {getReason(r)} <span className="text-[var(--muted)]">({tx('oleh', 'by')} {getReviewer(r)})</span>
            </div>
          </div>
          <button
            type="button"
            onClick={hideVisible}
            aria-label={hideLabel}
            title={hideTitle}
            className="p-1 -mr-1 -mt-1 rounded-lg text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] shrink-0 transition-colors"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
        <div className="flex items-center justify-end gap-1.5">
          {onOpenApproval && r.approvalId && (
            <button
              type="button"
              onClick={() => onOpenApproval(r.approvalId!, r.workspace)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text)]"
            >
              <ExternalLink className="w-3 h-3" />
              {tx('Buka Approval', 'Open Approval')}
            </button>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => singleMut.mutate(r.id)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] hover:opacity-90 text-xs font-semibold text-[var(--text)] disabled:opacity-50"
          >
            <CheckCheck className="w-3.5 h-3.5 text-[var(--green)]" />
            {busy ? tx('Menyimpan...', 'Saving...') : tx('Tandai Selesai', 'Mark Resolved')}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div
      role="region"
      aria-label={tx('Notifikasi penolakan approval', 'Approval rejection notifications')}
      className="pointer-events-auto rounded-xl border border-[var(--rose-line)] bg-[var(--surface-solid)] px-3.5 py-3 shadow-[0_12px_32px_rgba(244,63,94,0.16)] space-y-2"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-2 text-xs min-w-0">
          <AlertCircle className="w-4 h-4 text-[var(--rose)] shrink-0 mt-0.5" />
          <div className="min-w-0">
            <div className="font-bold text-[13px] text-[var(--rose)]">
              {tx(`${visibleItems.length} laporan ditolak belum diselesaikan`, `${visibleItems.length} unresolved rejected reports`)}
            </div>
            <div className="text-[var(--text-2)] truncate">
              [{visibleItems[0].workspace.toUpperCase()}] {visibleItems[0].caseName || visibleItems[0].tenant || visibleItems[0].id}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={hideVisible}
          aria-label={hideLabel}
          title={hideTitle}
          className="p-1 -mr-1 -mt-1 rounded-lg text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] shrink-0 transition-colors"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>

      <div className="flex items-center justify-end gap-1.5">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text)]"
        >
          {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          {expanded ? tx('Tutup', 'Close') : tx(`Lihat (${visibleItems.length})`, `View (${visibleItems.length})`)}
        </button>
        <button
          type="button"
          disabled={bulkMut.isPending}
          onClick={() => bulkMut.mutate(visibleItems.map((x) => x.id))}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] hover:opacity-90 text-xs font-semibold text-[var(--text)] disabled:opacity-50"
        >
          <CheckCheck className="w-3.5 h-3.5 text-[var(--green)]" />
          {bulkMut.isPending ? tx('Menyimpan...', 'Saving...') : tx('Selesaikan Semua', 'Resolve All')}
        </button>
      </div>

      {expanded && (
        <div className="max-h-56 overflow-y-auto rounded-lg border border-[var(--rose-line)] bg-[var(--surface)] divide-y divide-[var(--line)]">
          {visibleItems.map((r) => {
            const busy = resolvingIds.includes(r.id) || bulkMut.isPending;
            return (
              <div key={r.id} className="px-2.5 py-2 space-y-1.5">
                <div className="min-w-0 text-xs">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-bold font-mono-tabular uppercase text-[var(--rose)] shrink-0">
                      [{r.workspace}]
                    </span>
                    <span className="font-semibold text-[var(--text)] truncate">
                      {r.caseName || r.tenant || r.id}
                    </span>
                  </div>
                  <div className="text-[var(--text-2)] truncate">
                    {getReason(r)} <span className="text-[var(--muted)]">({tx('oleh', 'by')} {getReviewer(r)})</span>
                  </div>
                </div>
                <div className="flex items-center justify-end gap-1.5">
                  {onOpenApproval && r.approvalId && (
                    <button
                      type="button"
                      onClick={() => onOpenApproval(r.approvalId!, r.workspace)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[11px] font-medium text-[var(--text)]"
                    >
                      <ExternalLink className="w-3 h-3" />
                      {tx('Buka', 'Open')}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => singleMut.mutate(r.id)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-[var(--rose-line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[11px] font-medium text-[var(--text)] disabled:opacity-50"
                  >
                    <CheckCheck className="w-3 h-3 text-[var(--green)]" />
                    {resolvingIds.includes(r.id) ? '...' : tx('Selesai', 'Done')}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
