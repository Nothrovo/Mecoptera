import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  FileInput,
  Filter,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  Square,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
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
import { DedupBentoCard } from '../components/dedup/DedupBentoCard';
import { DedupInspectorPane } from '../components/dedup/DedupInspectorPane';
import type { WorkspaceKey } from '../components/layout/Topbar';
import { DateTimeRangePicker } from '../components/ui/DateTimeRangePicker';
import { StatusPill } from '../components/ui/Primitives';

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

function priorityBadgeCls(p: string): string {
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

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<PromiseSettledResult<R>[]> {
  const results = new Array<PromiseSettledResult<R>>(items.length);
  let cursor = 0;
  const workerCount = Math.min(Math.max(1, concurrency), items.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      try {
        results[idx] = { status: 'fulfilled', value: await fn(items[idx]) };
      } catch (reason) {
        results[idx] = { status: 'rejected', reason };
      }
    }
  });
  await Promise.all(workers);
  return results;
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
  const [openBlock, setOpenBlock] = useState<string | null>(null);
  const [openCategory, setOpenCategory] = useState('all');
  const [page, setPage] = useState(0);
  const pageSize = 25;

  const [batchMode, setBatchMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedClusters, setSelectedClusters] = useState<Record<string, SocFeedClusterItem>>({});
  const [activeClusterId, setActiveClusterId] = useState<string | null>(null);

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

  const sortBy =
    sortOption === 'level_desc'
      ? 'level'
      : sortOption === 'events_desc'
        ? 'events'
        : sortOption === 'tenant_asc'
          ? 'tenant'
          : 'window';
  const sortDir = sortOption === 'tenant_asc' ? 'asc' : 'desc';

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
    setBatchMode(false);
    setActiveClusterId(null);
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
    placeholderData: keepPreviousData,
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
    placeholderData: keepPreviousData,
  });

  const clusterItems = clustersQ.data?.items ?? [];

  // Keep the right-pane Inspector populated whenever opening a block or switching pages.
  useEffect(() => {
    if (openBlock === null) return;
    if (clusterItems.length === 0) {
      setActiveClusterId(null);
      return;
    }
    if (!activeClusterId || !clusterItems.some((c) => c.aggregationId === activeClusterId)) {
      setActiveClusterId(clusterItems[0].aggregationId);
    }
  }, [openBlock, clusterItems, activeClusterId]);

  const activeCluster = useMemo(
    () => clusterItems.find((c) => c.aggregationId === activeClusterId) ?? null,
    [clusterItems, activeClusterId],
  );

  const rawQ = useQuery({
    queryKey: ['soc-feed', 'raw', activeCluster?.aggregationId],
    queryFn: () => getSocFeedClusterRaw(activeCluster!.aggregationId, 50, 0),
    enabled: openBlock !== null && activeCluster !== null,
    staleTime: 60_000,
    retry: false,
  });

  const fetchClusterRawCached = useCallback(
    (aggId: string) =>
      qc.fetchQuery({
        queryKey: ['soc-feed', 'raw', aggId],
        queryFn: () => getSocFeedClusterRaw(aggId, 50, 0),
        staleTime: 60_000,
      }),
    [qc],
  );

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
                `+${res.sync.lastDedupSynced} cluster ditarik — sisa data dilanjutkan di background${cursorHint}`,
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
      const settled = await mapWithConcurrency(clusters, 4, async (c) => {
        const cached = await fetchClusterRawCached(c.aggregationId);
        return {
          clusterId: c.aggregationId,
          tenant: c.mecopteraTenant || c.tenantId,
          ruleDescription: c.ruleDescription || c.actionTtp || c.category,
          eventCount: c.eventCount,
          rawAlert: JSON.stringify(cached.opensearchPayload, null, 2),
        } satisfies DedupDraftPayload;
      });
      const prepared: DedupDraftPayload[] = [];
      const failed: string[] = [];
      settled.forEach((res, i) => {
        if (res.status === 'fulfilled') {
          prepared.push(res.value);
        } else {
          const msg = res.reason instanceof Error ? res.reason.message : String(res.reason);
          failed.push(`${clusters[i].aggregationId}: ${msg}`);
        }
      });
      if (prepared.length === 0) {
        throw new Error(failed[0] || tx('Gagal mengambil alert DEDUP-02', 'Failed to fetch DEDUP-02 alerts'));
      }
      await onLoadToQueueForm(prepared);
      return { loaded: prepared.length, failed };
    },
    onSuccess: (res) => {
      setSelectedIds([]);
      setSelectedClusters({});
      setBatchMode(false);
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

  const copyBatchJsonMut = useMutation({
    mutationFn: async (clusters: SocFeedClusterItem[]) => {
      const settled = await mapWithConcurrency(clusters, 4, async (c) => {
        const cached = await fetchClusterRawCached(c.aggregationId);
        return {
          aggregationId: c.aggregationId,
          tenant: c.mecopteraTenant || c.tenantId,
          payload: cached.opensearchPayload,
        };
      });
      const okItems: unknown[] = [];
      let failed = 0;
      for (const r of settled) {
        if (r.status === 'fulfilled') okItems.push(r.value);
        else failed++;
      }
      if (okItems.length === 0) {
        throw new Error(tx('Gagal mengambil payload JSON untuk disalin', 'Failed to fetch JSON payloads to copy'));
      }
      const copied = await copyToClipboard(JSON.stringify(okItems, null, 2));
      if (!copied) {
        throw new Error(tx('Gagal menyalin ke clipboard', 'Failed to copy to clipboard'));
      }
      return { count: okItems.length, failed };
    },
    onSuccess: (res) => {
      onToast(
        'success',
        res.failed > 0
          ? tx(
              `${res.count} JSON disalin (${res.failed} gagal diambil)`,
              `${res.count} JSON payloads copied (${res.failed} failed)`,
            )
          : tx(`${res.count} JSON disalin ke clipboard`, `${res.count} JSON payloads copied to clipboard`),
      );
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : tx('Gagal menyalin JSON batch', 'Failed to copy batch JSON'));
    },
  });

  const overview = overviewQ.data;
  const blocks: SocFeedBentoBlock[] = overview?.blocks ?? [];
  const sync = overview?.sync;
  const activeBlockMeta = useMemo(
    () => blocks.find((b) => b.blockKey === openBlock) ?? null,
    [blocks, openBlock],
  );
  const totalPages = Math.max(1, Math.ceil((clustersQ.data?.total ?? 0) / pageSize));

  const allPageSelected =
    clusterItems.length > 0 && clusterItems.every((c) => selectedIds.includes(c.aggregationId));

  const handleOpenBlock = useCallback((blockKey: string, category = 'all') => {
    setOpenBlock(blockKey);
    setOpenCategory(category);
  }, []);

  const toggleSelect = useCallback(
    (item: SocFeedClusterItem) => {
      const id = item.aggregationId;
      setSelectedIds((prev) => {
        const exists = prev.includes(id);
        setSelectedClusters((prevMap) => {
          const nextMap = { ...prevMap };
          if (exists) delete nextMap[id];
          else nextMap[id] = item;
          return nextMap;
        });
        return exists ? prev.filter((x) => x !== id) : [...prev, id];
      });
    },
    [],
  );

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

  const selectedList = useMemo(
    () =>
      selectedIds
        .map((id) => selectedClusters[id] ?? clusterItems.find((c) => c.aggregationId === id))
        .filter((c): c is SocFeedClusterItem => Boolean(c)),
    [selectedIds, selectedClusters, clusterItems],
  );
  const selectedRawTotal = useMemo(
    () => selectedList.reduce((acc, c) => acc + c.eventCount, 0),
    [selectedList],
  );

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

  const handleLoadSingle = useCallback(
    (cluster: SocFeedClusterItem) => {
      loadToFormMut.mutate([cluster]);
    },
    [loadToFormMut],
  );

  return (
    <div className="space-y-4 pb-24">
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
              <Settings2 className="w-3.5 h-3.5" aria-hidden="true" />
              {tx('Pengaturan', 'Settings')}
            </button>
          )}
          <button
            type="button"
            disabled={syncMut.isPending || !sync?.configured}
            onClick={() => syncMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncMut.isPending ? 'animate-spin' : ''}`} aria-hidden="true" />
            {tx('Sync Sekarang', 'Sync Now')}
          </button>
          <button
            type="button"
            disabled={stopSyncMut.isPending || !canStopSync}
            onClick={() => stopSyncMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-xs font-semibold hover:opacity-90 disabled:opacity-45"
          >
            <Square className="w-3 h-3 fill-current" aria-hidden="true" />
            {tx('Stop Sync', 'Stop Sync')}
          </button>
          <button
            type="button"
            onClick={() => {
              void overviewQ.refetch();
              if (openBlock !== null) void clustersQ.refetch();
            }}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold text-[var(--text)] hover:bg-[var(--surface-hover)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${overviewQ.isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
            {tx('Segarkan', 'Refresh')}
          </button>
        </div>
      </div>

      {/* Sync error banner */}
      {sync?.lastError && (
        <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--rose)]">
          <div className="flex items-start gap-2 min-w-0">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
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

      {/* Unconfigured onboarding banner */}
      {sync && !sync.configured && (
        <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-[var(--amber)]">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-bold">
                {tx('SOC Feed Export API belum dikonfigurasi', 'SOC Feed Export API is not configured yet')}
              </div>
              <div className="opacity-90 mt-0.5">
                {isAdmin
                  ? tx(
                      'Masukkan Base URL dan EXPORT_API_KEY dashboard upstream di Pengaturan → SOC Feed (Dedup).',
                      'Configure the upstream dashboard Base URL and EXPORT_API_KEY in Settings → SOC Feed (Dedup).',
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

      {/* Filter Toolbar */}
      <div
        data-tour="dedup-filters"
        className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-3 space-y-2.5 shadow-[var(--shadow)]"
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label={tx('Filter Tenant', 'Filter Tenant')}
            value={tenant}
            onChange={(e) => setTenant(e.target.value)}
            className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="all">
              {tx(`Semua Tenant (${workspace.toUpperCase()})`, `All Tenants (${workspace.toUpperCase()})`)}
            </option>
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
            <Search
              className="w-3.5 h-3.5 text-[var(--muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder={tx('Cari rule, IP, host, ID...', 'Search rule, IP, host, ID...')}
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
            <Filter className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{tx('Filter Field', 'Field Filters')}</span>
            {advancedFilterCount > 0 && (
              <span className="px-1.5 py-0.5 rounded-full text-[10px] bg-[var(--primary-bg)] text-[var(--primary-ink)] font-mono-tabular">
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
                  <RotateCcw className="w-3 h-3" aria-hidden="true" />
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
                className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
              />
            </div>
          </div>
        )}
      </div>

      {/* Compression Strip */}
      <div className="rounded-xl border border-[var(--line)] bg-[var(--topbar-bg)] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono-tabular">
          <span className="text-[var(--muted)] font-semibold">
            {(overview?.totalRawAlerts ?? 0).toLocaleString('id-ID')} raw alerts
          </span>
          <ArrowRight className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" aria-hidden="true" />
          <strong className="text-[var(--text)]">
            {(overview?.totalClusters ?? 0).toLocaleString('id-ID')} dedup clusters
          </strong>
          <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)]">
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
                aria-pressed={active}
                onClick={() => setPriority(active ? 'all' : p)}
                className={`px-2.5 py-0.5 rounded-full text-xs font-mono-tabular font-semibold border transition-opacity ${priorityBadgeCls(
                  p,
                )} ${active ? 'ring-2 ring-[var(--ws-accent)]' : 'opacity-85 hover:opacity-100'}`}
              >
                {p}: {overview?.priorityCounts?.[p] ?? 0}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Content: Symmetric 6-Block Bento Overview OR FigCraft Split-View Triage */}
      <div data-tour="dedup-bento">
        {openBlock === null ? (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {overviewQ.isLoading && blocks.length === 0
              ? Array.from({ length: 6 }).map((_, i) => (
                  <div
                    key={i}
                    className="h-[296px] rounded-xl border border-[var(--line)] bg-[var(--surface)] animate-pulse"
                  />
                ))
              : blocks.map((b) => (
                  <DedupBentoCard key={b.blockKey} block={b} onOpenBlock={handleOpenBlock} />
                ))}
          </div>
        ) : (
          <div className="space-y-3">
            {/* Block Switcher Strip */}
            <div className="rounded-xl border border-[var(--line)] bg-[var(--topbar-bg)] p-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setOpenBlock(null);
                    setOpenCategory('all');
                  }}
                  className="h-[30px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold text-[var(--text)] inline-flex items-center gap-1 hover:bg-[var(--surface-hover)]"
                >
                  <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  {tx('Semua Blok', 'All Blocks')}
                </button>
                <span className="hidden sm:block w-px h-5 bg-[var(--line)] mx-1" aria-hidden="true" />
                <button
                  type="button"
                  onClick={() => handleOpenBlock('all', 'all')}
                  className={`h-[30px] px-2.5 rounded-[7px] text-[11px] font-semibold border transition-colors ${
                    openBlock === 'all'
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                      : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {tx('Semua', 'All')} ({overview?.totalClusters ?? 0})
                </button>
                {blocks.map((b) => (
                  <button
                    key={b.blockKey}
                    type="button"
                    onClick={() => handleOpenBlock(b.blockKey, 'all')}
                    className={`h-[30px] px-2.5 rounded-[7px] text-[11px] font-semibold border transition-colors ${
                      openBlock === b.blockKey
                        ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                        : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                    }`}
                  >
                    {b.title.split('&')[0].trim()} ({b.clusterCount})
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                <select
                  aria-label={tx('Urutkan', 'Sort by')}
                  value={sortOption}
                  onChange={(e) =>
                    setSortOption(
                      e.target.value as 'window_desc' | 'level_desc' | 'events_desc' | 'tenant_asc',
                    )
                  }
                  className="h-[30px] px-2 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-[11px] font-medium text-[var(--text)]"
                >
                  <option value="window_desc">{tx('Urut: Terbaru', 'Sort: Latest')}</option>
                  <option value="level_desc">{tx('Urut: Level Tertinggi', 'Sort: Highest Level')}</option>
                  <option value="events_desc">{tx('Urut: Events Terbanyak', 'Sort: Most Events')}</option>
                  <option value="tenant_asc">{tx('Urut: Tenant A–Z', 'Sort: Tenant A–Z')}</option>
                </select>

                <button
                  type="button"
                  onClick={() => {
                    if (batchMode) {
                      setBatchMode(false);
                      setSelectedIds([]);
                      setSelectedClusters({});
                    } else {
                      setBatchMode(true);
                    }
                  }}
                  className={`h-[30px] px-2.5 rounded-lg border text-[11px] font-semibold transition-colors ${
                    batchMode
                      ? 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
                      : 'border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {batchMode ? tx('Batal Batch', 'Cancel Batch') : tx('Pilih Batch', 'Batch Select')}
                </button>
              </div>
            </div>

            {/* Sub-category Pills Bar */}
            {activeBlockMeta && Object.keys(activeBlockMeta.categoryCounts ?? {}).length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => setOpenCategory('all')}
                  className={`h-[28px] px-2.5 rounded-lg text-[11px] font-semibold border transition-colors ${
                    openCategory === 'all'
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                      : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {tx('Semua Kategori', 'All Categories')} ({activeBlockMeta.clusterCount})
                </button>
                {Object.entries(activeBlockMeta.categoryCounts)
                  .sort((a, b) => b[1] - a[1])
                  .map(([label, cnt]) => (
                    <button
                      key={label}
                      type="button"
                      onClick={() => setOpenCategory(openCategory === label ? 'all' : label)}
                      className={`h-[28px] px-2.5 rounded-lg font-mono-tabular text-[10.5px] font-semibold border transition-colors ${
                        openCategory === label
                          ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)] border-transparent'
                          : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                      }`}
                    >
                      {label} ({cnt})
                    </button>
                  ))}
              </div>
            )}

            {/* Split-View Workspace: Left Compact List (5 cols) | Right Inline Inspector (7 cols) */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
              {/* Left Pane: Dedup Cluster List */}
              <div className="lg:col-span-5 rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] overflow-hidden shadow-[var(--shadow)] flex flex-col">
                <div className="h-10 px-3.5 bg-[var(--surface-2)] border-b border-[var(--line)] flex items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    {(batchMode || selectedIds.length > 0) && (
                      <button
                        type="button"
                        onClick={toggleSelectAllPage}
                        aria-label={tx('Pilih semua di halaman ini', 'Select all on this page')}
                        className={`w-[18px] h-[18px] rounded border inline-flex items-center justify-center shrink-0 transition-colors ${
                          allPageSelected
                            ? 'bg-[var(--primary-bg)] border-[var(--primary-bg)] text-[var(--primary-ink)]'
                            : 'bg-[var(--surface)] border-[var(--line-strong)]'
                        }`}
                      >
                        {allPageSelected && <Check className="w-3 h-3" aria-hidden="true" />}
                      </button>
                    )}
                    <Layers className="w-3.5 h-3.5 text-[var(--ws-accent-text)] shrink-0" aria-hidden="true" />
                    <span className="font-bold text-[var(--text-2)] truncate">
                      {openBlock === 'all'
                        ? tx('Semua Blok', 'All Blocks')
                        : activeBlockMeta?.title ?? openBlock}{' '}
                      · {(clustersQ.data?.total ?? 0).toLocaleString('id-ID')}
                    </span>
                  </div>
                  {clustersQ.isFetching && (
                    <span className="font-mono-tabular text-[10.5px] text-[var(--muted)]">
                      {tx('memuat...', 'syncing...')}
                    </span>
                  )}
                </div>

                <div className="divide-y divide-[var(--line)] max-h-[680px] overflow-y-auto">
                  {clustersQ.isLoading && clusterItems.length === 0 ? (
                    <div className="p-4 space-y-2.5">
                      {[0, 1, 2, 3, 4].map((i) => (
                        <div key={i} className="h-[74px] rounded-lg bg-[var(--surface-2)] animate-pulse" />
                      ))}
                    </div>
                  ) : clusterItems.length === 0 ? (
                    <div className="py-12 px-4 text-center text-xs text-[var(--muted)]">
                      {tx('Tidak ada cluster dedup pada filter ini.', 'No dedup clusters match this filter.')}
                    </div>
                  ) : (
                    clusterItems.map((c) => {
                      const isSelected = selectedIds.includes(c.aggregationId);
                      const isActive = c.aggregationId === activeClusterId;
                      const catLabel =
                        c.subcategory && c.subcategory.toLowerCase() !== 'general'
                          ? c.subcategory
                          : c.category || c.domain || '-';
                      return (
                        <div
                          key={c.aggregationId}
                          onClick={() => setActiveClusterId(c.aggregationId)}
                          className={`px-3.5 py-3 flex items-start gap-2.5 cursor-pointer transition-colors ${
                            isActive
                              ? 'bg-[var(--ws-accent-soft)]'
                              : isSelected
                                ? 'bg-[var(--ws-accent-soft)]/55'
                                : 'hover:bg-[var(--surface-hover)]'
                          }`}
                        >
                          <button
                            type="button"
                            aria-label={`Select ${c.aggregationId}`}
                            aria-pressed={isSelected}
                            onClick={(e) => {
                              e.stopPropagation();
                              toggleSelect(c);
                            }}
                            className={`mt-0.5 w-[18px] h-[18px] rounded border inline-flex items-center justify-center shrink-0 transition-colors ${
                              isSelected
                                ? 'bg-[var(--primary-bg)] border-[var(--primary-bg)] text-[var(--primary-ink)]'
                                : 'bg-[var(--surface)] border-[var(--line-strong)] hover:border-[var(--ws-accent)]'
                            }`}
                          >
                            {isSelected && <Check className="w-3 h-3" aria-hidden="true" />}
                          </button>

                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-1">
                                <span
                                  className={`px-1.5 py-0.5 rounded-full border font-mono-tabular text-[9.5px] font-semibold ${priorityBadgeCls(
                                    c.priority,
                                  )}`}
                                >
                                  {c.priority}
                                </span>
                                {(c.ruleLevel ?? 0) > 0 && (
                                  <span className="px-1.5 py-0.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular text-[9.5px] font-semibold text-[var(--text)]">
                                    Lvl {c.ruleLevel}
                                  </span>
                                )}
                                <span className="px-1.5 py-0.5 rounded border border-[var(--line)] bg-[var(--control)] font-mono-tabular text-[9.5px] font-semibold text-[var(--text-2)] truncate max-w-[120px]">
                                  {catLabel}
                                </span>
                              </div>
                              <span className="font-mono-tabular text-[10px] font-semibold text-[var(--muted)] shrink-0">
                                {c.eventCount.toLocaleString('id-ID')} raw
                              </span>
                            </div>

                            <div className="text-[12.5px] font-semibold text-[var(--text)] leading-snug line-clamp-2">
                              {c.ruleDescription || c.actionTtp || catLabel}
                            </div>

                            <div className="flex items-center justify-between gap-2 text-[10.5px]">
                              <span className="font-mono-tabular text-[var(--muted)] truncate">
                                {c.actor || '-'} -&gt; {c.target || '-'}
                              </span>
                              <span className="font-medium text-[var(--text-2)] shrink-0 flex items-center gap-1.5">
                                {c.alreadyPromoted && c.promotion?.runId && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onInspectRun(c.promotion!.runId);
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)] font-mono-tabular text-[9.5px] font-semibold inline-flex items-center gap-0.5 hover:opacity-85"
                                  >
                                    <CheckCircle2 className="w-2.5 h-2.5" aria-hidden="true" />
                                    {c.promotion.ticketNumber || 'Case'}
                                  </button>
                                )}
                                <span className="truncate max-w-[110px]">
                                  {c.mecopteraTenant || c.tenantId}
                                </span>
                              </span>
                            </div>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>

                {/* Pagination */}
                {(clustersQ.data?.total ?? 0) > pageSize && (
                  <div className="border-t border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2 flex items-center justify-between text-[11px]">
                    <span className="text-[var(--muted)] font-mono-tabular">
                      {tx('Hal', 'Page')} {page + 1} / {totalPages}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={page === 0}
                        onClick={() => setPage((p) => Math.max(0, p - 1))}
                        className="h-[28px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-semibold disabled:opacity-40"
                      >
                        {tx('Sebelumnya', 'Prev')}
                      </button>
                      <button
                        type="button"
                        disabled={page + 1 >= totalPages}
                        onClick={() => setPage((p) => p + 1)}
                        className="h-[28px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-semibold disabled:opacity-40"
                      >
                        {tx('Berikutnya', 'Next')}
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Right Pane: Inline Forensics & Raw JSON Inspector */}
              <div className="lg:col-span-7 lg:sticky lg:top-[72px]">
                <DedupInspectorPane
                  cluster={activeCluster}
                  rawData={rawQ.data}
                  rawLoading={rawQ.isLoading}
                  rawError={
                    rawQ.isError
                      ? rawQ.error instanceof Error
                        ? rawQ.error.message
                        : tx('Gagal mengambil raw payload', 'Failed to fetch raw payload')
                      : null
                  }
                  loadingToForm={loadToFormMut.isPending}
                  onInspectIP={onInspectIP}
                  onInspectRun={onInspectRun}
                  onLoadSingle={handleLoadSingle}
                  onToast={onToast}
                />
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Sticky Multi-Select Batch Action Bar (matches FigCraft Screen 4) */}
      {selectedIds.length > 0 && (
        <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-40 w-[min(94vw,820px)] rounded-xl border border-[#0369A1] bg-[#082F49] text-[#F0F9FF] shadow-2xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-xs">
            <span className="px-2.5 py-0.5 rounded-full bg-[#0EA5E9] text-[#041322] font-mono-tabular font-bold text-[11px]">
              {selectedIds.length} {tx('dipilih', 'selected')}
            </span>
            <span className="font-semibold text-[#F0F9FF] font-mono-tabular">
              {selectedRawTotal.toLocaleString('id-ID')} raw events
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => {
                setSelectedIds([]);
                setSelectedClusters({});
                setBatchMode(false);
              }}
              className="h-[34px] px-3 rounded-lg border border-[#38BDF8] bg-[#0C4A6E] text-[#E0F2FE] font-semibold hover:opacity-90"
            >
              {tx('Batal', 'Cancel')}
            </button>
            <button
              type="button"
              disabled={copyBatchJsonMut.isPending}
              onClick={() => selectedList.length > 0 && copyBatchJsonMut.mutate(selectedList)}
              className="h-[34px] px-3 rounded-lg border border-[#38BDF8] bg-[#0C4A6E] text-[#E0F2FE] font-semibold inline-flex items-center gap-1.5 hover:opacity-90 disabled:opacity-60"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              {copyBatchJsonMut.isPending
                ? tx('Menyalin...', 'Copying...')
                : tx(`Salin ${selectedIds.length} JSON`, `Copy ${selectedIds.length} JSON`)}
            </button>
            <button
              type="button"
              disabled={loadToFormMut.isPending}
              onClick={() => selectedList.length > 0 && loadToFormMut.mutate(selectedList)}
              className="h-[34px] px-4 rounded-lg bg-[#0EA5E9] text-[#041322] font-bold inline-flex items-center gap-1.5 hover:bg-[#38BDF8] disabled:opacity-60"
            >
              <FileInput className="w-3.5 h-3.5" aria-hidden="true" />
              {loadToFormMut.isPending
                ? tx('Memuat...', 'Loading...')
                : tx(`Masukkan ${selectedIds.length} ke Form`, `Load ${selectedIds.length} to Form`)}
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
