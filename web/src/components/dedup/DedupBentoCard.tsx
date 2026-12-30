import { ArrowRight } from 'lucide-react';
import { memo, useMemo } from 'react';
import type { SocFeedBentoBlock } from '../../lib/api';
import { useI18n } from '../../lib/i18n';

interface BlockAccent {
  dot: string;
  count: string;
  chip: string;
}

const BLOCK_ACCENTS: Record<string, BlockAccent> = {
  malware_c2: {
    dot: 'bg-rose-500',
    count: 'text-[var(--rose)]',
    chip: 'bg-[var(--rose-bg)] text-[var(--rose)] border-[var(--rose-line)]',
  },
  web_attack: {
    dot: 'bg-orange-500',
    count: 'text-[var(--orange)]',
    chip: 'bg-[var(--orange-bg)] text-[var(--orange)] border-[var(--orange-line)]',
  },
  auth_credential: {
    dot: 'bg-amber-500',
    count: 'text-[var(--amber)]',
    chip: 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]',
  },
  recon_discovery: {
    dot: 'bg-sky-500',
    count: 'text-[var(--ws-accent-text)]',
    chip: 'bg-[var(--sky-pill-bg)] text-[var(--sky-pill-ink)] border-[var(--sky-pill-line)]',
  },
  cve_vuln: {
    dot: 'bg-violet-500',
    count: 'text-[var(--violet)]',
    chip: 'bg-[var(--violet-bg)] text-[var(--violet)] border-[var(--violet-line)]',
  },
  system_ops: {
    dot: 'bg-slate-500',
    count: 'text-[var(--text)]',
    chip: 'bg-[var(--control)] text-[var(--text-2)] border-[var(--line-strong)]',
  },
};

function priorityPillCls(priority: string): string {
  switch ((priority || '').toUpperCase()) {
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

export interface DedupBentoCardProps {
  block: SocFeedBentoBlock;
  onOpenBlock: (blockKey: string, category?: string) => void;
}

export const DedupBentoCard = memo(function DedupBentoCard({
  block,
  onOpenBlock,
}: DedupBentoCardProps) {
  const { tx } = useI18n();
  const accent = BLOCK_ACCENTS[block.blockKey] ?? BLOCK_ACCENTS.system_ops;
  const hasClusters = block.clusterCount > 0;

  const catEntries = useMemo(
    () =>
      Object.entries(block.categoryCounts ?? {})
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5),
    [block.categoryCounts],
  );

  return (
    <article
      className="h-[296px] rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] hover:border-[var(--ws-accent-line)] p-5 flex flex-col gap-3 shadow-[var(--shadow)] transition-colors cursor-pointer"
      onClick={() => onOpenBlock(block.blockKey, 'all')}
    >
      {/* Band 1: Header (h-6 locked) */}
      <div className="h-6 flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <span
            aria-hidden="true"
            className={`w-2.5 h-2.5 rounded-full shrink-0 ${hasClusters ? accent.dot : 'bg-[var(--muted)]/50'}`}
          />
          <h2 className="text-sm font-bold text-[var(--text)] truncate">{block.title}</h2>
        </div>
        {hasClusters ? (
          <span
            className={`h-[22px] px-2 rounded-full border inline-flex items-center font-mono-tabular text-[10.5px] font-semibold shrink-0 ${priorityPillCls(
              block.maxPriority,
            )}`}
          >
            {block.maxPriority}
          </span>
        ) : (
          <span className="h-[22px] px-2 rounded-full border border-[var(--line-strong)] bg-[var(--control)] text-[var(--muted)] inline-flex items-center font-mono-tabular text-[10px] font-semibold shrink-0">
            {tx('KOSONG', 'EMPTY')}
          </span>
        )}
      </div>

      {/* Band 2: Cluster Metric (h-10 locked) */}
      <div className="h-10 flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-baseline gap-2 min-w-0">
          <span
            className={`font-mono-tabular text-[28px] leading-none font-bold ${
              hasClusters ? accent.count : 'text-[var(--muted)]'
            }`}
          >
            {block.clusterCount.toLocaleString('id-ID')}
          </span>
          <span className="text-xs font-semibold text-[var(--text-2)] whitespace-nowrap">
            cluster dedup
          </span>
        </div>
        <div className="text-right font-mono-tabular leading-tight shrink-0">
          <div className="text-[11px] font-semibold text-[var(--text-2)]">
            {block.rawCount.toLocaleString('id-ID')} raw
          </div>
          <div className="text-[10.5px] text-[var(--muted)]">-{block.noisePct}% noise</div>
        </div>
      </div>

      {/* Band 3: Canonical Pills (h-12 locked to 2 rows for strict symmetry) */}
      <div className="h-12 overflow-hidden flex flex-wrap content-start gap-1.5 shrink-0">
        {catEntries.length > 0 ? (
          catEntries.map(([label, cnt]) => (
            <button
              key={label}
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onOpenBlock(block.blockKey, label);
              }}
              className={`h-[21px] px-2 rounded-md border inline-flex items-center font-mono-tabular text-[10px] font-semibold uppercase hover:opacity-85 transition-opacity ${accent.chip}`}
            >
              <span className="truncate max-w-[140px]">{label}</span>
              <span className="ml-1 opacity-85">{cnt}</span>
            </button>
          ))
        ) : (
          <span className="h-[21px] px-2 rounded-md border border-[var(--line)] bg-[var(--surface-2)] text-[var(--muted)] inline-flex items-center font-mono-tabular text-[10px] font-medium">
            {tx('Tidak ada alert aktif', 'No active alerts')}
          </span>
        )}
      </div>

      {/* Band 4: Top Alert Preview (h-[60px] locked) */}
      <div className="h-[60px] rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 flex flex-col justify-center gap-1 overflow-hidden shrink-0">
        {block.topPreview ? (
          <>
            <div
              className="text-[11.5px] font-semibold text-[var(--text)] truncate"
              title={block.topPreview.title}
            >
              {block.topPreview.title}
            </div>
            <div className="font-mono-tabular text-[10.5px] text-[var(--muted)] truncate">
              {block.topPreview.actor || '-'} -&gt; {block.topPreview.target || '-'} ·{' '}
              {block.topPreview.tenantId}
            </div>
          </>
        ) : (
          <>
            <div className="text-[11.5px] font-semibold text-[var(--muted)] truncate">
              {tx('Belum ada cluster pada filter ini', 'No clusters match this filter')}
            </div>
            <div className="font-mono-tabular text-[10.5px] text-[var(--muted)]/80 truncate">
              {tx('Ubah rentang waktu atau filter tenant', 'Adjust time range or tenant filter')}
            </div>
          </>
        )}
      </div>

      {/* Band 5: Card Footer (h-9 locked with top divider) */}
      <div className="h-9 border-t border-[var(--line)] pt-2.5 flex items-center justify-between gap-2 shrink-0 mt-auto">
        <span className="text-[11px] text-[var(--muted)] truncate">
          {hasClusters
            ? tx('Klik untuk triage alert', 'Open to triage alerts')
            : tx('Tidak perlu tindakan', 'No action required')}
        </span>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onOpenBlock(block.blockKey, 'all');
          }}
          className="w-[104px] h-[26px] rounded-[7px] border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-[11px] font-semibold inline-flex items-center justify-center gap-1 hover:bg-[var(--control-hover)] transition-colors shrink-0"
        >
          <span>{hasClusters ? tx('Buka Blok', 'Open Block') : tx('Lihat', 'View')}</span>
          <ArrowRight className="w-3 h-3 shrink-0" aria-hidden="true" />
        </button>
      </div>
    </article>
  );
});
