import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Code2,
  Columns3,
  Copy,
  FileInput,
  Filter,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  ShieldAlert,
  Square,
  Table2,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  getSocFeedClusterRaw,
  getSocFeedClusters,
  getSocFeedOverview,
  stopSocFeedSync,
  syncSocFeed,
  type SocFeedBentoBlock,
  type SocFeedClusterItem,
} from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../lib/i18n';
import { useDebouncedValue } from '../lib/useDebouncedValue';
import type { WorkspaceKey } from '../components/layout/Topbar';
import { DateTimeRangePicker } from '../components/ui/DateTimeRangePicker';
import { NativeDialog, StatusPill } from '../components/ui/Primitives';

export interface DedupDraftPayload {
  clusterId: string;
  tenant: string;
  ruleDescription?: string;
  eventCount?: number;
  rawAlert: string;
}

interface DeduplicationViewProps {
  workspace: WorkspaceKey;
  isAdmin: boolean;
  onNavigateSettings?: () => void;
  onLoadToQueueForm: (items: DedupDraftPayload[]) => Promise<void>;
  onInspectRun: (runId: string) => void;
  onInspectIP: (ip: string) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}

interface BlockStyle {
  border: string;
  dot: string;
  count: string;
  chip: string;
  btn: string;
}

const BLOCK_STYLES: Record<string, BlockStyle> = {
  malware_c2: {
    border: 'border-rose-400/50 hover:border-rose-400',
    dot: 'bg-rose-500',
    count: 'text-rose-500',
    chip: 'bg-rose-500/12 text-rose-600 dark:text-rose-300 border-rose-500/30',
    btn: 'bg-rose-500/12 text-rose-600 dark:text-rose-300 border-rose-500/30 hover:bg-rose-500/20',
  },
  web_attack: {
    border: 'border-orange-400/50 hover:border-orange-400',
    dot: 'bg-orange-500',
    count: 'text-orange-500',
    chip: 'bg-orange-500/12 text-orange-600 dark:text-orange-300 border-orange-500/30',
    btn: 'bg-orange-500/12 text-orange-600 dark:text-orange-300 border-orange-500/30 hover:bg-orange-500/20',
  },
  auth_credential: {
    border: 'border-amber-400/50 hover:border-amber-400',
    dot: 'bg-amber-500',
    count: 'text-amber-500',
    chip: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/30',
    btn: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/30 hover:bg-amber-500/20',
  },
  recon_discovery: {
    border: 'border-sky-400/50 hover:border-sky-400',
    dot: 'bg-sky-500',
    count: 'text-sky-500',
    chip: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/30',
    btn: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/30 hover:bg-sky-500/20',
  },
  cve_vuln: {
    border: 'border-violet-400/50 hover:border-violet-400',
    dot: 'bg-violet-500',
    count: 'text-violet-500',
    chip: 'bg-violet-500/12 text-violet-700 dark:text-violet-300 border-violet-500/30',
    btn: 'bg-violet-500/12 text-violet-700 dark:text-violet-300 border-violet-500/30 hover:bg-violet-500/20',
  },
  system_ops: {
    border: 'border-[var(--line-strong)] hover:border-[var(--text-2)]',
    dot: 'bg-slate-500',
    count: 'text-[var(--text)]',
    chip: 'bg-[var(--control)] text-[var(--text-2)] border-[var(--line)]',
    btn: 'bg-[var(--control)] text-[var(--text-2)] border-[var(--line-strong)] hover:bg-[var(--surface-hover)]',
  },
};

function priorityBadgeCls(p: string): string {
  switch ((p || '').toUpperCase()) {
    case 'P0':
      return 'bg-[var(--rose-bg)] text-[var(--rose)] border-[var(--rose-line)]';
    case 'P1':
      return 'bg-[var(--orange-bg)] text-[var(--orange)] border-[var(--orange-line)]';
    case 'P2':
      return 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]';
    default:
      return 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]';
  }
}

function relativeTime(iso?: string): string {
  if (!iso) return '-';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '-';
  const diffSec = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h`;
  return `${Math.floor(diffHr / 24)}d`;
}

function formatWIB(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('id-ID', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function looksLikeIP(val?: string): boolean {
  if (!val) return false;
  const s = val.trim();
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || s.includes(':');
}

type DedupColumnKey =
  | 'priority'
  | 'ruleLevel'
  | 'ruleDescription'
  | 'ruleId'
  | 'category'
  | 'activity'
  | 'actor'
  | 'target'
  | 'tenant'
  | 'events'
  | 'window'
  | 'confidence'
  | 'aggregationId';

interface DedupColumnDef {
  key: DedupColumnKey;
  labelId: string;
  labelEn: string;
  align?: 'left' | 'right';
}

const DEDUP_COLUMNS: DedupColumnDef[] = [
  { key: 'priority', labelId: 'Prioritas', labelEn: 'Priority' },
  { key: 'ruleLevel', labelId: 'Level', labelEn: 'Level' },
  { key: 'ruleDescription', labelId: 'Rule Deskripsi', labelEn: 'Rule Description' },
  { key: 'ruleId', labelId: 'Rule ID', labelEn: 'Rule ID' },
  { key: 'category', labelId: 'Kategori', labelEn: 'Category' },
  { key: 'activity', labelId: 'Activity', labelEn: 'Activity' },
  { key: 'actor', labelId: 'Actor / Src IP', labelEn: 'Actor / Src IP' },
  { key: 'target', labelId: 'Target / Host', labelEn: 'Target / Host' },
  { key: 'tenant', labelId: 'Tenant', labelEn: 'Tenant' },
  { key: 'events', labelId: 'Events', labelEn: 'Events', align: 'right' },
  { key: 'window', labelId: 'Waktu', labelEn: 'Window' },
  { key: 'confidence', labelId: 'Confidence', labelEn: 'Confidence', align: 'right' },
  { key: 'aggregationId', labelId: 'Aggregation ID', labelEn: 'Aggregation ID' },
];

const DEFAULT_VISIBLE_COLUMNS: DedupColumnKey[] = [
  'priority',
  'ruleLevel',
  'ruleDescription',
  'actor',
  'target',
  'tenant',
  'events',
  'window',
];

const COLUMN_STORAGE_KEY = 'mecoptera:dedup:visible-columns:v1';

function loadVisibleColumns(): DedupColumnKey[] {
  try {
    const raw = localStorage.getItem(COLUMN_STORAGE_KEY);
    if (!raw) return DEFAULT_VISIBLE_COLUMNS;
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return DEFAULT_VISIBLE_COLUMNS;
    const valid = new Set<DedupColumnKey>(DEDUP_COLUMNS.map((c) => c.key));
    const filtered = parsed.filter((k): k is DedupColumnKey => typeof k === 'string' && valid.has(k as DedupColumnKey));
    return filtered.length > 0 ? filtered : DEFAULT_VISIBLE_COLUMNS;
  } catch {
    return DEFAULT_VISIBLE_COLUMNS;
  }
}

const LEVEL_PRESETS = [
  { key: 'low', label: 'Low (0–6)', min: '0', max: '6', activeCls: 'bg-sky-600 text-white border-sky-600' },
  { key: 'med', label: 'Med (7–11)', min: '7', max: '11', activeCls: 'bg-amber-600 text-white border-amber-600' },
  { key: 'high', label: 'High (12–14)', min: '12', max: '14', activeCls: 'bg-orange-600 text-white border-orange-600' },
  { key: 'crit', label: 'Crit (15+)', min: '15', max: '', activeCls: 'bg-rose-600 text-white border-rose-600' },
] as const;

export function DeduplicationView({
  workspace,
  isAdmin,
  onNavigateSettings,
  onLoadToQueueForm,
  onInspectRun,
  onInspectIP,
  onToast,
}: DeduplicationViewProps) {
  const { tx } = useI18n();
  const qc = useQueryClient();

  const [tenant, setTenant] = useState('all');
  const [dateRange, setDateRange] = useState<{ from: string; to: string }>({ from: '', to: '' });
  const [priority, setPriority] = useState('all');
  const [status, setStatus] = useState<'active_no_fp' | 'all'>('active_no_fp');
  const [searchInput, setSearchInput] = useState('');
  const search = useDebouncedValue(searchInput, 250);

  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const [minLevel, setMinLevel] = useState('');
  const [maxLevel, setMaxLevel] = useState('');
  const [ruleIdInput, setRuleIdInput] = useState('');
  const [ruleDescInput, setRuleDescInput] = useState('');
  const [actorInput, setActorInput] = useState('');
  const [targetInput, setTargetInput] = useState('');
  const [activityInput, setActivityInput] = useState('');
  const [minEvents, setMinEvents] = useState('');

  const ruleIdFilter = useDebouncedValue(ruleIdInput, 250);
  const ruleDescFilter = useDebouncedValue(ruleDescInput, 250);
  const actorFilter = useDebouncedValue(actorInput, 250);
  const targetFilter = useDebouncedValue(targetInput, 250);
  const activityFilter = useDebouncedValue(activityInput, 250);

  const [sortOption, setSortOption] = useState<'window_desc' | 'level_desc' | 'events_desc' | 'tenant_asc'>('window_desc');
  const [visibleColumns, setVisibleColumns] = useState<DedupColumnKey[]>(loadVisibleColumns);
  const [colMenuOpen, setColMenuOpen] = useState(false);
  const colMenuRef = useRef<HTMLDivElement>(null);

  const [openBlock, setOpenBlock] = useState<string | null>(null);
  const [openCategory, setOpenCategory] = useState('all');
  const [page, setPage] = useState(0);
  const pageSize = 25;

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedClusters, setSelectedClusters] = useState<Record<string, SocFeedClusterItem>>({});

  const [rawTarget, setRawTarget] = useState<SocFeedClusterItem | null>(null);
  const [rawTab, setRawTab] = useState<'opensearch' | 'upstream'>('opensearch');

  const advancedFilterCount = useMemo(() => {
    let n = 0;
    if (minLevel.trim() !== '' || maxLevel.trim() !== '') n++;
    if (ruleIdInput.trim() !== '') n++;
    if (ruleDescInput.trim() !== '') n++;
    if (actorInput.trim() !== '') n++;
    if (targetInput.trim() !== '') n++;
    if (activityInput.trim() !== '') n++;
    if (minEvents.trim() !== '') n++;
    return n;
  }, [minLevel, maxLevel, ruleIdInput, ruleDescInput, actorInput, targetInput, activityInput, minEvents]);

  const sortBy = sortOption === 'level_desc' ? 'level' : sortOption === 'events_desc' ? 'events' : sortOption === 'tenant_asc' ? 'tenant' : 'window';
  const sortDir = sortOption === 'tenant_asc' ? 'asc' : 'desc';

  const activeColumnDefs = useMemo(
    () => DEDUP_COLUMNS.filter((c) => visibleColumns.includes(c.key)),
    [visibleColumns],
  );

  useEffect(() => {
    try {
      localStorage.setItem(COLUMN_STORAGE_KEY, JSON.stringify(visibleColumns));
    } catch {
      // ignore storage quota errors
    }
  }, [visibleColumns]);

  useEffect(() => {
    if (!colMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (colMenuRef.current && !colMenuRef.current.contains(e.target as Node)) setColMenuOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    return () => window.removeEventListener('mousedown', onDown);
  }, [colMenuOpen]);

  useEffect(() => {
    setPage(0);
  }, [
    workspace,
    tenant,
    dateRange.from,
    dateRange.to,
    priority,
    status,
    search,
    minLevel,
    maxLevel,
    ruleIdFilter,
    ruleDescFilter,
    actorFilter,
    targetFilter,
    activityFilter,
    minEvents,
    sortOption,
    openBlock,
    openCategory,
  ]);

  useEffect(() => {
    setSelectedIds([]);
    setSelectedClusters({});
  }, [workspace]);

  const overviewQ = useQuery({
    queryKey: [
      'soc-feed',
      'overview',
      workspace,
      tenant,
      dateRange.from,
      dateRange.to,
      priority,
      status,
      search,
      minLevel,
      maxLevel,
      ruleIdFilter,
      ruleDescFilter,
      actorFilter,
      targetFilter,
      activityFilter,
      minEvents,
    ],
    queryFn: () =>
      getSocFeedOverview({
        workspace,
        tenant,
        range: dateRange.from || dateRange.to ? undefined : 'all',
        from: dateRange.from || undefined,
        to: dateRange.to || undefined,
        priority,
        status,
        search,
        minLevel,
        maxLevel,
        ruleId: ruleIdFilter,
        ruleDesc: ruleDescFilter,
        actor: actorFilter,
        target: targetFilter,
        activity: activityFilter,
        minEvents,
      }),
    refetchInterval: (q) => {
      const s = q.state.data?.sync;
      return !s?.stopped && (s?.syncing || s?.hasMore) ? 5_000 : 30_000;
    },
  });

  const clustersQ = useQuery({
    queryKey: [
      'soc-feed',
      'clusters',
      workspace,
      openBlock,
      openCategory,
      tenant,
      dateRange.from,
      dateRange.to,
      priority,
      status,
      search,
      minLevel,
      maxLevel,
      ruleIdFilter,
      ruleDescFilter,
      actorFilter,
      targetFilter,
      activityFilter,
      minEvents,
      sortBy,
      sortDir,
      page,
    ],
    queryFn: () =>
      getSocFeedClusters({
        workspace,
        block: openBlock && openBlock !== 'all' ? openBlock : undefined,
        category: openCategory,
        tenant,
        range: dateRange.from || dateRange.to ? undefined : 'all',
        from: dateRange.from || undefined,
        to: dateRange.to || undefined,
        priority,
        status,
        search,
        minLevel,
        maxLevel,
        ruleId: ruleIdFilter,
        ruleDesc: ruleDescFilter,
        actor: actorFilter,
        target: targetFilter,
        activity: activityFilter,
        minEvents,
        sortBy,
        sortDir,
        limit: pageSize,
        offset: page * pageSize,
      }),
    enabled: openBlock !== null,
  });

  const rawQ = useQuery({
    queryKey: ['soc-feed', 'raw', rawTarget?.aggregationId],
    queryFn: () => getSocFeedClusterRaw(rawTarget!.aggregationId, 50, 0),
    enabled: rawTarget !== null,
    retry: false,
  });

  const syncMut = useMutation({
    mutationFn: () => syncSocFeed(),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['soc-feed'] });
      const cursorHint = res.sync.cursorSince ? ` · cursor ${formatWIB(res.sync.cursorSince)} WIB` : '';
      onToast(
        res.sync.stopped ? 'info' : 'success',
        res.sync.stopped
          ? tx('Sync SOC Feed dihentikan', 'SOC Feed sync stopped')
          : res.sync.hasMore
            ? tx(
                `+${res.sync.lastDedupSynced} cluster ditarik — sisa data terbaru dilanjutkan di background${cursorHint}`,
                `+${res.sync.lastDedupSynced} clusters pulled — remaining data continuing in background${cursorHint}`,
              )
            : tx(
                `Sync selesai (${res.sync.lastDedupSynced} cluster)`,
                `Sync completed (${res.sync.lastDedupSynced} clusters)`,
              ),
      );
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : tx('Gagal sync SOC Feed', 'SOC Feed sync failed'));
    },
  });

  const stopSyncMut = useMutation({
    mutationFn: stopSocFeedSync,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['soc-feed'] });
      void qc.invalidateQueries({ queryKey: ['soc-feed-config'] });
      onToast('info', tx('Sync SOC Feed dihentikan', 'SOC Feed sync stopped'));
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : tx('Gagal menghentikan sync', 'Failed to stop sync'));
    },
  });

  const loadToFormMut = useMutation({
    mutationFn: async (clusters: SocFeedClusterItem[]) => {
      const prepared: DedupDraftPayload[] = [];
      const failed: string[] = [];
      for (const c of clusters) {
        try {
          const cached =
            rawTarget?.aggregationId === c.aggregationId && rawQ.data
              ? rawQ.data
              : await getSocFeedClusterRaw(c.aggregationId, 50, 0);
          prepared.push({
            clusterId: c.aggregationId,
            tenant: c.mecopteraTenant || c.tenantId,
            ruleDescription: c.ruleDescription || c.actionTtp || c.category,
            eventCount: c.eventCount,
            rawAlert: JSON.stringify(cached.opensearchPayload, null, 2),
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          failed.push(`${c.aggregationId}: ${msg}`);
        }
      }
      if (prepared.length === 0) {
        throw new Error(failed[0] || tx('Gagal mengambil alert DEDUP-02', 'Failed to fetch DEDUP-02 alerts'));
      }
      await onLoadToQueueForm(prepared);
      return { loaded: prepared.length, failed };
    },
    onSuccess: (res) => {
      setSelectedIds([]);
      setSelectedClusters({});
      if (rawTarget) setRawTarget(null);
      if (res.failed.length > 0) {
        onToast(
          'error',
          tx(
            `${res.failed.length} cluster gagal diambil: ${res.failed[0]}`,
            `${res.failed.length} cluster(s) failed to fetch: ${res.failed[0]}`,
          ),
        );
      }
    },
    onError: (err) => {
      onToast(
        'error',
        err instanceof Error
          ? err.message
          : tx('Gagal memuat alert ke Form Antrian', 'Failed to load alert into Queue Form'),
      );
    },
  });

  const overview = overviewQ.data;
  const blocks: SocFeedBentoBlock[] = overview?.blocks ?? [];
  const sync = overview?.sync;
  const activeBlockMeta = useMemo(
    () => blocks.find((b) => b.blockKey === openBlock) ?? null,
    [blocks, openBlock],
  );
  const clusterItems = clustersQ.data?.items ?? [];
  const totalPages = Math.max(1, Math.ceil((clustersQ.data?.total ?? 0) / pageSize));

  const allPageSelected =
    clusterItems.length > 0 && clusterItems.every((c) => selectedIds.includes(c.aggregationId));

  const toggleSelect = (id: string) => {
    const found = clusterItems.find((c) => c.aggregationId === id);
    setSelectedIds((prev) => {
      const exists = prev.includes(id);
      setSelectedClusters((prevMap) => {
        const nextMap = { ...prevMap };
        if (exists) {
          delete nextMap[id];
        } else if (found) {
          nextMap[id] = found;
        }
        return nextMap;
      });
      return exists ? prev.filter((x) => x !== id) : [...prev, id];
    });
  };

  const toggleSelectAllPage = () => {
    if (allPageSelected) {
      const pageSet = new Set(clusterItems.map((c) => c.aggregationId));
      setSelectedIds((prev) => prev.filter((id) => !pageSet.has(id)));
      setSelectedClusters((prevMap) => {
        const nextMap = { ...prevMap };
        for (const id of pageSet) delete nextMap[id];
        return nextMap;
      });
    } else {
      const merged = new Set([...selectedIds, ...clusterItems.map((c) => c.aggregationId)]);
      setSelectedIds(Array.from(merged));
      setSelectedClusters((prevMap) => {
        const nextMap = { ...prevMap };
        for (const c of clusterItems) nextMap[c.aggregationId] = c;
        return nextMap;
      });
    }
  };

  const canStopSync = Boolean(
    sync?.configured &&
      (syncMut.isPending || sync.syncing || sync.hasMore || (sync.enabled && !sync.stopped)),
  );

  const syncLabel = !sync
    ? tx('Memuat...', 'Loading...')
    : !sync.configured
      ? tx('Belum Dikonfigurasi', 'Unconfigured')
      : sync.syncing
        ? tx('Menyinkronkan...', 'Syncing...')
        : sync.stopped
          ? tx('Sync Dihentikan', 'Sync Stopped')
          : sync.lastError
            ? tx('Sync Error', 'Sync Error')
            : sync.hasMore
              ? tx('Menarik data...', 'Catching up...')
              : sync.lastSuccessAt
                ? `API Sync · ${relativeTime(sync.lastSuccessAt)} ${tx('lalu', 'ago')}`
                : tx('Menunggu Sync', 'Waiting Sync');

  const syncStatusKey = !sync?.configured
    ? 'unconfigured'
    : sync.syncing || sync.hasMore
      ? 'running'
      : sync.stopped
        ? 'skipped'
        : sync.lastError
          ? 'degraded'
          : 'healthy';

  const rawJsonText = useMemo(() => {
    if (!rawQ.data) return '';
    const payload = rawTab === 'opensearch' ? rawQ.data.opensearchPayload : rawQ.data.rawItems;
    return JSON.stringify(payload, null, 2);
  }, [rawQ.data, rawTab]);

  return (
    <div className="space-y-4 pb-20">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">
            Deduplication
          </h1>
          <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-bold uppercase bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]">
            {workspace.toUpperCase()} Scope
          </span>
          <StatusPill
            status={syncStatusKey}
            label={syncLabel}
            tooltip={
              sync?.lastError ||
              (sync?.cursorSince ? `Cursor: ${formatWIB(sync.cursorSince)} WIB` : undefined)
            }
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onNavigateSettings && (
            <button
              type="button"
              onClick={onNavigateSettings}
              className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold text-[var(--text)] hover:bg-[var(--surface-hover)]"
            >
              <Settings2 className="w-3.5 h-3.5" />
              {tx('Pengaturan', 'Settings')}
            </button>
          )}
          <button
            type="button"
            disabled={syncMut.isPending || !sync?.configured}
            onClick={() => syncMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncMut.isPending ? 'animate-spin' : ''}`} />
            {tx('Sync Sekarang', 'Sync Now')}
          </button>
          <button
            type="button"
            disabled={stopSyncMut.isPending || !canStopSync}
            onClick={() => stopSyncMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-xs font-semibold hover:opacity-90 disabled:opacity-45"
          >
            <Square className="w-3 h-3 fill-current" />
            {tx('Stop Sync', 'Stop Sync')}
          </button>
          <button
            type="button"
            onClick={() => {
              void overviewQ.refetch();
              if (openBlock) void clustersQ.refetch();
            }}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold text-[var(--text)] hover:bg-[var(--surface-hover)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${overviewQ.isFetching ? 'animate-spin' : ''}`} />
            {tx('Segarkan', 'Refresh')}
          </button>
        </div>
      </div>

      {/* Visible sync error banner */}
      {sync?.lastError && (
        <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--rose)]">
          <div className="flex items-start gap-2 min-w-0">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="font-mono-tabular break-words">
              {tx('Error sync terakhir', 'Last sync error')}: {sync.lastError}
              {sync.cursorSince ? ` (cursor ${formatWIB(sync.cursorSince)} WIB)` : ''}
            </span>
          </div>
          <button
            type="button"
            disabled={syncMut.isPending || !sync.configured}
            onClick={() => syncMut.mutate()}
            className="h-[30px] px-2.5 rounded-lg border border-[var(--rose-line)] bg-[var(--surface)] text-[var(--rose)] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            {tx('Coba Sync Lagi', 'Retry Sync')}
          </button>
        </div>
      )}

      {/* Onboarding banner when unconfigured */}
      {sync && !sync.configured && (
        <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-[var(--amber)]">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <div>
              <div className="font-bold">
                {tx('SOC Feed Export API belum dikonfigurasi', 'SOC Feed Export API is not configured yet')}
              </div>
              <div className="opacity-90 mt-0.5">
                {isAdmin
                  ? tx(
                      'Masukkan Base URL dan EXPORT_API_KEY dashboard upstream di Pengaturan → SOC Feed (Dedup). Tidak ada URL atau key yang di-hardcode.',
                      'Configure the upstream dashboard Base URL and EXPORT_API_KEY in Settings → SOC Feed (Dedup). Zero URLs or keys are hardcoded.',
                    )
                  : tx(
                      'Hubungi Admin untuk mengisi Base URL dan API Key dashboard upstream di Pengaturan.',
                      'Ask an Admin to configure the upstream dashboard Base URL and API Key in Settings.',
                    )}
              </div>
            </div>
          </div>
          {onNavigateSettings && (
            <button
              type="button"
              onClick={onNavigateSettings}
              className="h-[34px] px-3 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold"
            >
              {tx('Buka Pengaturan SOC Feed', 'Open SOC Feed Settings')}
            </button>
          )}
        </div>
      )}

      {/* Filter Bar */}
      <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-3 space-y-2.5 shadow-[var(--shadow)]">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] p-0.5 text-xs font-semibold">
            <button
              type="button"
              onClick={() => {
                setOpenBlock(null);
                setOpenCategory('all');
              }}
              className={`h-[30px] px-2.5 rounded-md inline-flex items-center gap-1 transition-colors ${
                openBlock === null
                  ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]'
                  : 'text-[var(--text-2)] hover:text-[var(--text)] border border-transparent'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              Bento
            </button>
            <button
              type="button"
              onClick={() => {
                setOpenBlock('all');
                setOpenCategory('all');
              }}
              className={`h-[30px] px-2.5 rounded-md inline-flex items-center gap-1 transition-colors ${
                openBlock !== null
                  ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]'
                  : 'text-[var(--text-2)] hover:text-[var(--text)] border border-transparent'
              }`}
            >
              <Table2 className="w-3.5 h-3.5" />
              {tx('Tabel', 'Table')}
            </button>
          </div>

          <select
            aria-label={tx('Filter Tenant', 'Filter Tenant')}
            value={tenant}
            onChange={(e) => setTenant(e.target.value)}
            className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="all">{tx(`Semua Tenant (${workspace.toUpperCase()})`, `All Tenants (${workspace.toUpperCase()})`)}</option>
            {(overview?.tenants ?? []).map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <select
            aria-label={tx('Prioritas', 'Priority')}
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="all">{tx('Prioritas: Semua', 'Priority: All')}</option>
            <option value="P0">P0</option>
            <option value="P1">P1</option>
            <option value="P2">P2</option>
            <option value="P3">P3</option>
          </select>

          <select
            aria-label={tx('Status', 'Status')}
            value={status}
            onChange={(e) => setStatus(e.target.value as 'active_no_fp' | 'all')}
            className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="active_no_fp">{tx('Status: Aktif (Tanpa FP)', 'Status: Active (No FP)')}</option>
            <option value="all">{tx('Status: Semua Cluster', 'Status: All Clusters')}</option>
          </select>

          <div className="relative flex-1 min-w-[180px]">
            <Search className="w-3.5 h-3.5 text-[var(--muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder={tx('Cari cepat (rule, IP, host, ID)...', 'Quick search (rule, IP, host, ID)...')}
              className="w-full h-[36px] pl-8 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>

          <button
            type="button"
            onClick={() => setShowAdvancedFilters((v) => !v)}
            className={`h-[36px] px-3 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors ${
              showAdvancedFilters || advancedFilterCount > 0
                ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
            }`}
          >
            <Filter className="w-3.5 h-3.5" />
            <span>{tx('Filter Field', 'Field Filters')}</span>
            {advancedFilterCount > 0 && (
              <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-[var(--primary-bg)] text-[var(--primary-ink)] font-mono-tabular">
                {advancedFilterCount}
              </span>
            )}
          </button>

          <DateTimeRangePicker
            from={dateRange.from}
            to={dateRange.to}
            onChange={setDateRange}
            placeholder={tx('Semua Waktu (WIB)', 'All Time (WIB)')}
          />
        </div>

        {(showAdvancedFilters || advancedFilterCount > 0) && (
          <div className="pt-2.5 border-t border-[var(--line)] space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-semibold text-[var(--muted)] mr-1">Rule Level:</span>
                {LEVEL_PRESETS.map((p) => {
                  const active = minLevel === p.min && maxLevel === p.max;
                  return (
                    <button
                      key={p.key}
                      type="button"
                      onClick={() => {
                        if (active) {
                          setMinLevel('');
                          setMaxLevel('');
                        } else {
                          setMinLevel(p.min);
                          setMaxLevel(p.max);
                        }
                      }}
                      className={`h-[28px] px-2.5 rounded-full text-[11px] font-semibold border transition-colors ${
                        active
                          ? p.activeCls
                          : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                      }`}
                    >
                      {p.label}
                    </button>
                  );
                })}
              </div>
              {advancedFilterCount > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setMinLevel('');
                    setMaxLevel('');
                    setRuleIdInput('');
                    setRuleDescInput('');
                    setActorInput('');
                    setTargetInput('');
                    setActivityInput('');
                    setMinEvents('');
                  }}
                  className="h-[28px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[11px] font-semibold inline-flex items-center gap-1 text-[var(--text-2)] hover:text-[var(--text)]"
                >
                  <RotateCcw className="w-3 h-3" />
                  {tx('Reset Filter Field', 'Reset Field Filters')}
                </button>
              )}
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2">
              <input
                type="number"
                min={0}
                max={20}
                value={minLevel}
                onChange={(e) => setMinLevel(e.target.value)}
                placeholder="Min Lvl"
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
              />
              <input
                type="number"
                min={0}
                max={20}
                value={maxLevel}
                onChange={(e) => setMaxLevel(e.target.value)}
                placeholder="Max Lvl"
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
              />
              <input
                type="text"
                value={ruleIdInput}
                onChange={(e) => setRuleIdInput(e.target.value)}
                placeholder="Rule ID"
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
              />
              <input
                type="text"
                value={ruleDescInput}
                onChange={(e) => setRuleDescInput(e.target.value)}
                placeholder={tx('Rule Deskripsi', 'Rule Description')}
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text)] xl:col-span-2"
              />
              <input
                type="text"
                value={actorInput}
                onChange={(e) => setActorInput(e.target.value)}
                placeholder="Actor / Src IP"
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
              />
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="Target / Host"
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
              />
              <input
                type="text"
                value={activityInput}
                onChange={(e) => setActivityInput(e.target.value)}
                placeholder={tx('Kategori / Activity', 'Category / Activity')}
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text)]"
              />
              <input
                type="number"
                min={1}
                value={minEvents}
                onChange={(e) => setMinEvents(e.target.value)}
                placeholder="Min Events"
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)] sm:col-span-1"
              />
            </div>
          </div>
        )}
      </div>

      {/* KPI Strip */}
      <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono-tabular">
          <span className="text-[var(--text-2)]">
            {(overview?.totalRawAlerts ?? 0).toLocaleString('id-ID')} raw alerts
          </span>
          <ArrowRight className="w-3.5 h-3.5 text-[var(--muted)]" />
          <strong className="text-[var(--text)]">
            {(overview?.totalClusters ?? 0).toLocaleString('id-ID')} dedup clusters
          </strong>
          <span className="px-2 py-0.5 rounded-full text-[11px] bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)]">
            -{overview?.noiseReductionPct ?? 0}% noise
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(['P0', 'P1', 'P2', 'P3'] as const).map((p) => {
            const active = priority === p;
            return (
              <button
                key={p}
                type="button"
                onClick={() => setPriority(active ? 'all' : p)}
                className={`px-2.5 py-0.5 rounded-full text-xs font-mono-tabular font-semibold border transition-opacity ${priorityBadgeCls(p)} ${
                  active ? 'ring-2 ring-[var(--ws-accent)]' : 'opacity-85 hover:opacity-100'
                }`}
              >
                {p}: {overview?.priorityCounts?.[p] ?? 0}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Content: Overview (6 Bento Blocks) OR Block Open (Forensics List) */}
      {openBlock === null ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {blocks.map((b) => {
            const style = BLOCK_STYLES[b.blockKey] ?? BLOCK_STYLES.system_ops;
            const catEntries = Object.entries(b.categoryCounts ?? {}).sort((a, c) => c[1] - a[1]);
            return (
              <article
                key={b.blockKey}
                className={`rounded-2xl border bg-[var(--surface)] p-4 flex flex-col justify-between gap-4 shadow-[var(--shadow)] transition-colors ${style.border}`}
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${style.dot}`} />
                      <h2 className="text-sm font-bold text-[var(--text)] truncate">{b.title}</h2>
                    </div>
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold font-mono-tabular border shrink-0 ${priorityBadgeCls(b.maxPriority)}`}>
                      {b.maxPriority}
                    </span>
                  </div>

                  <div className="flex items-baseline gap-2.5">
                    <span className={`text-3xl font-bold font-mono-tabular leading-none ${style.count}`}>
                      {b.clusterCount.toLocaleString('id-ID')}
                    </span>
                    <div className="text-[11px] leading-tight">
                      <div className="font-semibold text-[var(--text-2)]">cluster dedup</div>
                      <div className="text-[var(--muted)] font-mono-tabular">
                        {b.rawCount.toLocaleString('id-ID')} raw (-{b.noisePct}%)
                      </div>
                    </div>
                  </div>

                  {catEntries.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {catEntries.slice(0, 5).map(([label, cnt]) => (
                        <button
                          key={label}
                          type="button"
                          onClick={() => {
                            setOpenBlock(b.blockKey);
                            setOpenCategory(label);
                          }}
                          className={`px-2 py-0.5 rounded-md text-[10px] font-bold uppercase border ${style.chip} hover:opacity-85`}
                        >
                          {label} {cnt}
                        </button>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-[var(--muted)] italic">
                      {tx('Belum ada cluster pada filter ini', 'No clusters match the current filter')}
                    </div>
                  )}
                </div>

                <div className="space-y-3">
                  {b.topPreview && (
                    <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 text-[11px] space-y-0.5">
                      <div className="font-semibold text-[var(--text)] truncate" title={b.topPreview.title}>
                        {b.topPreview.title}
                      </div>
                      <div className="text-[var(--muted)] font-mono-tabular truncate">
                        {b.topPreview.actor || '-'} → {b.topPreview.target || '-'} · {b.topPreview.tenantId}
                      </div>
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] text-[var(--muted)]">
                      {tx('Klik untuk triage alert', 'Open to triage alerts')}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setOpenBlock(b.blockKey);
                        setOpenCategory('all');
                      }}
                      className={`h-[32px] px-3 rounded-lg border text-xs font-semibold inline-flex items-center gap-1 transition-colors ${style.btn}`}
                    >
                      {tx('Buka Blok', 'Open Block')}
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      ) : (
        <div className="space-y-3">
          {/* Block header + quick switcher */}
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-3 flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setOpenBlock(null);
                  setOpenCategory('all');
                }}
                className="h-[32px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-semibold inline-flex items-center gap-1 hover:bg-[var(--surface-hover)]"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                {tx('Kembali ke Bento', 'Back to Bento')}
              </button>
              <span className="text-sm font-bold text-[var(--text)] flex items-center gap-1.5">
                <Layers className="w-4 h-4 text-[var(--ws-accent)]" />
                {openBlock === 'all' ? tx('Semua Blok', 'All Blocks') : activeBlockMeta?.title ?? openBlock}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => {
                  setOpenBlock('all');
                  setOpenCategory('all');
                }}
                className={`px-2 py-1 rounded-md text-[11px] font-semibold border transition-colors ${
                  openBlock === 'all'
                    ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                    : 'bg-[var(--surface-2)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                }`}
              >
                {tx('Semua', 'All')} ({overview?.totalClusters ?? 0})
              </button>
              {blocks.map((b) => (
                <button
                  key={b.blockKey}
                  type="button"
                  onClick={() => {
                    setOpenBlock(b.blockKey);
                    setOpenCategory('all');
                  }}
                  className={`px-2 py-1 rounded-md text-[11px] font-semibold border transition-colors ${
                    openBlock === b.blockKey
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                      : 'bg-[var(--surface-2)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {b.title.split('&')[0].trim()} ({b.clusterCount})
                </button>
              ))}

              <select
                aria-label={tx('Urutkan', 'Sort by')}
                value={sortOption}
                onChange={(e) => setSortOption(e.target.value as 'window_desc' | 'level_desc' | 'events_desc' | 'tenant_asc')}
                className="h-[28px] px-2 rounded-md border border-[var(--line-strong)] bg-[var(--surface-2)] text-[11px] text-[var(--text)]"
              >
                <option value="window_desc">{tx('Urut: Terbaru', 'Sort: Latest')}</option>
                <option value="level_desc">{tx('Urut: Level Tertinggi', 'Sort: Highest Level')}</option>
                <option value="events_desc">{tx('Urut: Events Terbanyak', 'Sort: Most Events')}</option>
                <option value="tenant_asc">{tx('Urut: Tenant A–Z', 'Sort: Tenant A–Z')}</option>
              </select>

              <div ref={colMenuRef} className="relative">
                <button
                  type="button"
                  onClick={() => setColMenuOpen((v) => !v)}
                  className="h-[28px] px-2.5 rounded-md border border-[var(--line-strong)] bg-[var(--surface-2)] text-[11px] font-semibold inline-flex items-center gap-1 hover:bg-[var(--surface-hover)]"
                >
                  <Columns3 className="w-3.5 h-3.5" />
                  {tx('Kolom', 'Columns')} ({visibleColumns.length})
                </button>
                {colMenuOpen && (
                  <div className="absolute right-0 mt-1.5 z-40 w-[230px] rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl p-2.5 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between pb-1.5 border-b border-[var(--line)]">
                      <span className="font-bold text-[var(--text)]">{tx('Pilih Field / Kolom', 'Toggle Fields / Columns')}</span>
                      <div className="flex items-center gap-2 text-[10px]">
                        <button
                          type="button"
                          onClick={() => setVisibleColumns(DEDUP_COLUMNS.map((c) => c.key))}
                          className="text-[var(--ws-accent-text)] hover:underline font-semibold"
                        >
                          {tx('Semua', 'All')}
                        </button>
                        <button
                          type="button"
                          onClick={() => setVisibleColumns(DEFAULT_VISIBLE_COLUMNS)}
                          className="text-[var(--muted)] hover:text-[var(--text)] underline"
                        >
                          Reset
                        </button>
                      </div>
                    </div>
                    <div className="max-h-[260px] overflow-auto space-y-1">
                      {DEDUP_COLUMNS.map((col) => {
                        const checked = visibleColumns.includes(col.key);
                        return (
                          <label
                            key={col.key}
                            className="flex items-center gap-2 px-1.5 py-1 rounded hover:bg-[var(--surface-hover)] cursor-pointer text-[var(--text-2)]"
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => {
                                setVisibleColumns((prev) => {
                                  if (prev.includes(col.key)) {
                                    return prev.length > 1 ? prev.filter((k) => k !== col.key) : prev;
                                  }
                                  return [...prev, col.key];
                                });
                              }}
                              className="accent-[var(--ws-accent)]"
                            />
                            <span>{tx(col.labelId, col.labelEn)}</span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Category filter chips */}
          {activeBlockMeta && Object.keys(activeBlockMeta.categoryCounts ?? {}).length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => setOpenCategory('all')}
                className={`px-2.5 py-1 rounded-full text-[11px] font-semibold border ${
                  openCategory === 'all'
                    ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)] border-transparent'
                    : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)]'
                }`}
              >
                {tx('Semua Kategori', 'All Categories')}
              </button>
              {Object.entries(activeBlockMeta.categoryCounts).map(([label, cnt]) => (
                <button
                  key={label}
                  type="button"
                  onClick={() => setOpenCategory(openCategory === label ? 'all' : label)}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-semibold border ${
                    openCategory === label
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                      : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {label} ({cnt})
                </button>
              ))}
            </div>
          )}

          {/* Forensics table */}
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] overflow-hidden shadow-[var(--shadow)]">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[var(--surface-2)] border-b border-[var(--line)] text-[var(--muted)] uppercase tracking-wider text-[10px]">
                    <th className="py-2.5 px-3 w-9">
                      <input
                        type="checkbox"
                        checked={allPageSelected}
                        onChange={toggleSelectAllPage}
                        aria-label={tx('Pilih semua di halaman ini', 'Select all on this page')}
                        className="accent-[var(--ws-accent)]"
                      />
                    </th>
                    {activeColumnDefs.map((col) => (
                      <th
                        key={col.key}
                        className={`py-2.5 px-3 whitespace-nowrap ${col.align === 'right' ? 'text-right' : ''}`}
                      >
                        {tx(col.labelId, col.labelEn)}
                      </th>
                    ))}
                    <th className="py-2.5 px-3 text-right">{tx('Aksi', 'Actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--line)]">
                  {clustersQ.isLoading ? (
                    <tr>
                      <td colSpan={activeColumnDefs.length + 2} className="py-10 text-center text-[var(--muted)] font-mono-tabular">
                        {tx('Memuat cluster...', 'Loading clusters...')}
                      </td>
                    </tr>
                  ) : clusterItems.length === 0 ? (
                    <tr>
                      <td colSpan={activeColumnDefs.length + 2} className="py-10 text-center text-[var(--muted)]">
                        {tx('Tidak ada cluster dedup pada filter ini.', 'No dedup clusters match this filter.')}
                      </td>
                    </tr>
                  ) : (
                    clusterItems.map((c) => {
                      const selected = selectedIds.includes(c.aggregationId);
                      const renderCell = (key: DedupColumnKey) => {
                        switch (key) {
                          case 'priority':
                            return (
                              <span className={`inline-flex px-2 py-0.5 rounded-full text-[11px] font-bold font-mono-tabular border ${priorityBadgeCls(c.priority)}`}>
                                {c.priority}
                              </span>
                            );
                          case 'ruleLevel':
                            return (c.ruleLevel ?? 0) > 0 ? (
                              <span className="inline-flex px-1.5 py-0.5 rounded bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-mono-tabular font-bold text-[11px]">
                                Lvl {c.ruleLevel}
                              </span>
                            ) : (
                              <span className="text-[var(--muted)] font-mono-tabular">-</span>
                            );
                          case 'ruleDescription':
                            return (
                              <div className="max-w-[340px]">
                                <div className="font-semibold text-[var(--text)] leading-snug">
                                  {c.ruleDescription || c.actionTtp || c.category || c.aggregationId}
                                </div>
                                {c.alreadyPromoted && (
                                  <button
                                    type="button"
                                    onClick={() => c.promotion?.runId && onInspectRun(c.promotion.runId)}
                                    className="mt-1 px-1.5 py-0.5 rounded bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)] font-mono-tabular text-[10px] font-semibold hover:opacity-85"
                                  >
                                    {c.promotion?.ticketNumber || tx('Sudah Jadi Case', 'Promoted')}
                                  </button>
                                )}
                              </div>
                            );
                          case 'ruleId':
                            return <span className="font-mono-tabular text-[var(--text-2)]">{c.ruleId || '-'}</span>;
                          case 'category':
                            return (
                              <span className="inline-flex px-1.5 py-0.5 rounded bg-[var(--control)] text-[var(--text-2)] text-[10px] font-semibold">
                                {c.subcategory && c.subcategory.toLowerCase() !== 'general' ? c.subcategory : c.category || c.domain || '-'}
                              </span>
                            );
                          case 'activity':
                            return <span className="font-mono-tabular text-[11px] text-[var(--text-2)] break-words max-w-[220px] inline-block">{c.actionTtp || '-'}</span>;
                          case 'actor':
                            return looksLikeIP(c.actor) ? (
                              <button
                                type="button"
                                onClick={() => onInspectIP(c.actor)}
                                className="font-mono-tabular text-[var(--ws-accent-text)] hover:underline"
                              >
                                {c.actor}
                              </button>
                            ) : (
                              <span className="font-mono-tabular text-[var(--text-2)]">{c.actor || '-'}</span>
                            );
                          case 'target':
                            return <span className="font-mono-tabular text-[var(--text)]">{c.target || '-'}</span>;
                          case 'tenant':
                            return <span className="font-mono-tabular text-[var(--text-2)]">{c.mecopteraTenant || c.tenantId}</span>;
                          case 'events':
                            return <span className="font-mono-tabular font-bold text-[var(--text)]">{c.eventCount.toLocaleString('id-ID')}</span>;
                          case 'window':
                            return <span className="font-mono-tabular text-[var(--muted)] whitespace-nowrap">{formatWIB(c.windowEnd || c.windowStart)}</span>;
                          case 'confidence':
                            return <span className="font-mono-tabular text-[var(--text-2)]">{c.confidenceScore > 0 ? `${Math.round(c.confidenceScore * 100)}%` : '-'}</span>;
                          case 'aggregationId':
                            return <span className="font-mono-tabular text-[10px] text-[var(--muted)]">{c.aggregationId}</span>;
                        }
                      };
                      return (
                        <tr
                          key={c.aggregationId}
                          className={`hover:bg-[var(--surface-hover)] transition-colors ${
                            selected ? 'bg-[var(--ws-accent-soft)]/50' : ''
                          }`}
                        >
                          <td className="py-2.5 px-3 align-top">
                            <input
                              type="checkbox"
                              checked={selected}
                              onChange={() => toggleSelect(c.aggregationId)}
                              aria-label={`Select ${c.aggregationId}`}
                              className="accent-[var(--ws-accent)] mt-0.5"
                            />
                          </td>
                          {activeColumnDefs.map((col) => (
                            <td
                              key={col.key}
                              className={`py-2.5 px-3 align-top ${col.align === 'right' ? 'text-right' : ''}`}
                            >
                              {renderCell(col.key)}
                            </td>
                          ))}
                          <td className="py-2.5 px-3 align-top text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => {
                                  setRawTab('opensearch');
                                  setRawTarget(c);
                                }}
                                className="h-[28px] px-2 rounded-md border border-[var(--line-strong)] bg-[var(--surface-2)] text-[11px] font-semibold inline-flex items-center gap-1 hover:bg-[var(--surface-hover)]"
                              >
                                <Code2 className="w-3 h-3" />
                                Raw
                              </button>
                              <button
                                type="button"
                                disabled={loadToFormMut.isPending}
                                onClick={() => loadToFormMut.mutate([c])}
                                className="h-[28px] px-2.5 rounded-md bg-[var(--primary-bg)] text-[var(--primary-ink)] text-[11px] font-semibold inline-flex items-center gap-1 hover:opacity-95 disabled:opacity-60"
                              >
                                <FileInput className="w-3 h-3" />
                                {tx('Masuk Form', 'Load to Form')}
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            {(clustersQ.data?.total ?? 0) > pageSize && (
              <div className="border-t border-[var(--line)] bg-[var(--surface-2)] px-4 py-2.5 flex items-center justify-between text-xs">
                <span className="text-[var(--muted)] font-mono-tabular">
                  {tx('Halaman', 'Page')} {page + 1} / {totalPages} ({clustersQ.data?.total ?? 0} cluster)
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={page === 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    className="h-[30px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] disabled:opacity-40"
                  >
                    {tx('Sebelumnya', 'Prev')}
                  </button>
                  <button
                    type="button"
                    disabled={page + 1 >= totalPages}
                    onClick={() => setPage((p) => p + 1)}
                    className="h-[30px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] disabled:opacity-40"
                  >
                    {tx('Berikutnya', 'Next')}
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Sticky Multi-Select Batch Action Bar */}
      {selectedIds.length > 0 && (
        <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-40 w-[min(92vw,760px)] rounded-2xl border border-[var(--ws-accent-line)] bg-[var(--surface-solid)]/95 backdrop-blur-md shadow-2xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-xs">
            <span className="w-6 h-6 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] flex items-center justify-center font-bold font-mono-tabular">
              {selectedIds.length}
            </span>
            <span className="font-semibold text-[var(--text)]">
              {tx(`${selectedIds.length} alert dipilih`, `${selectedIds.length} alerts selected`)}
            </span>
            <button
              type="button"
              onClick={() => {
                setSelectedIds([]);
                setSelectedClusters({});
              }}
              className="text-[var(--muted)] hover:text-[var(--text)] underline"
            >
              {tx('Batal', 'Clear')}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <span className="text-[var(--muted)] hidden sm:inline">
              {tx('Akan dibuka di Form Antrian untuk dicek sebelum dikirim', 'Opens in Queue Form for review before submit')}
            </span>
            <button
              type="button"
              disabled={loadToFormMut.isPending}
              onClick={() => {
                const targets = selectedIds
                  .map((id) => selectedClusters[id] ?? clusterItems.find((c) => c.aggregationId === id))
                  .filter((c): c is SocFeedClusterItem => Boolean(c));
                if (targets.length > 0) loadToFormMut.mutate(targets);
              }}
              className="h-[34px] px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold inline-flex items-center gap-1.5 hover:opacity-95 disabled:opacity-60"
            >
              <FileInput className="w-3.5 h-3.5" />
              {loadToFormMut.isPending
                ? tx('Memuat ke Form...', 'Loading to Form...')
                : tx(`Masukkan ke Form (${selectedIds.length})`, `Load to Form (${selectedIds.length})`)}
            </button>
          </div>
        </div>
      )}

      {/* Raw Wazuh JSON Inspector Modal */}
      <NativeDialog
        open={rawTarget !== null}
        onClose={() => setRawTarget(null)}
        ariaLabel={tx('Raw Wazuh JSON Inspector', 'Raw Wazuh JSON Inspector')}
        panelClassName="w-full max-w-4xl max-h-[88vh] rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl flex flex-col overflow-hidden"
      >
        <div className="px-4 py-3 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-sm font-bold text-[var(--text)]">
              <ShieldAlert className="w-4 h-4 text-[var(--ws-accent)] shrink-0" />
              <span className="truncate">
                {rawTarget?.ruleDescription || rawTarget?.category || 'Raw Wazuh JSON Inspector'}
              </span>
            </div>
            <div className="text-[11px] font-mono-tabular text-[var(--muted)] mt-0.5">
              {rawTarget?.aggregationId} · {rawTarget?.eventCount.toLocaleString('id-ID')} events
            </div>
          </div>
          <button
            type="button"
            onClick={() => setRawTarget(null)}
            aria-label={tx('Tutup', 'Close')}
            className="p-1.5 rounded-lg hover:bg-[var(--surface-hover)] text-[var(--muted)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="px-4 py-2 border-b border-[var(--line)] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setRawTab('opensearch')}
              className={`px-2.5 py-1 rounded-md font-semibold border ${
                rawTab === 'opensearch'
                  ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                  : 'border-transparent text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
              }`}
            >
              OpenSearch Payload (hits.hits)
            </button>
            <button
              type="button"
              onClick={() => setRawTab('upstream')}
              className={`px-2.5 py-1 rounded-md font-semibold border ${
                rawTab === 'upstream'
                  ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                  : 'border-transparent text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
              }`}
            >
              DEDUP-02 Alerts (Normalized + Raw)
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!rawJsonText}
              onClick={async () => {
                const ok = await copyToClipboard(rawJsonText);
                onToast(ok ? 'success' : 'error', ok ? tx('JSON disalin', 'JSON copied') : tx('Gagal menyalin', 'Copy failed'));
              }}
              className="h-[30px] px-2.5 rounded-md border border-[var(--line-strong)] bg-[var(--surface-2)] font-semibold inline-flex items-center gap-1 disabled:opacity-50"
            >
              <Copy className="w-3 h-3" />
              {tx('Salin JSON', 'Copy JSON')}
            </button>
            {rawTarget && (
              <button
                type="button"
                disabled={loadToFormMut.isPending}
                onClick={() => loadToFormMut.mutate([rawTarget])}
                className="h-[30px] px-3 rounded-md bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold inline-flex items-center gap-1 disabled:opacity-60"
              >
                <FileInput className="w-3 h-3" />
                {loadToFormMut.isPending ? tx('Memuat...', 'Loading...') : tx('Masuk Form', 'Load to Form')}
              </button>
            )}
          </div>
        </div>

        <div className="flex-1 overflow-auto p-4 bg-[var(--bg)]">
          {rawQ.isLoading ? (
            <div className="py-12 text-center text-xs font-mono-tabular text-[var(--muted)]">
              {tx('Mengambil raw payload dari Export API...', 'Fetching raw payload from Export API...')}
            </div>
          ) : rawQ.isError ? (
            <div className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] p-3 text-xs text-[var(--rose)] font-mono-tabular">
              {rawQ.error instanceof Error ? rawQ.error.message : tx('Gagal mengambil raw payload', 'Failed to fetch raw payload')}
            </div>
          ) : (
            <pre className="text-[11px] font-mono-tabular leading-relaxed text-[var(--text)] whitespace-pre-wrap break-words">
              {rawJsonText}
            </pre>
          )}
        </div>
      </NativeDialog>
    </div>
  );
}
