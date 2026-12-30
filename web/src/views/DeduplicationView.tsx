import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  FileInput,
  Filter,
  FilterX,
  LayoutGrid,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  Square,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  getSocFeedClusterRaw,
  getSocFeedClusters,
  getSocFeedExcludes,
  getSocFeedOverview,
  saveSocFeedExcludes,
  stopSocFeedSync,
  syncSocFeed,
  type SocFeedBentoBlock,
  type SocFeedClusterItem,
  type SocFeedExcludeRule,
} from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../lib/i18n';
import { useDebouncedValue } from '../lib/useDebouncedValue';
import { DedupBentoCard } from '../components/dedup/DedupBentoCard';
import { DedupExcludeModal } from '../components/dedup/DedupExcludeModal';
import { DedupInspectorPane } from '../components/dedup/DedupInspectorPane';
import type { WorkspaceKey } from '../components/layout/Topbar';
import { DateTimeRangePicker, getWorkdayRangeWIB } from '../components/ui/DateTimeRangePicker';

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
  sseConnected: boolean;
  activeBlock?: string | null;
  activeCategory?: string;
  initialPage?: number;
  onChangeRoute: (next: { block?: string | null; category?: string; page?: number; replace?: boolean }) => void;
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
  sseConnected,
  activeBlock = null,
  activeCategory = 'all',
  initialPage = 1,
  onChangeRoute,
  onNavigateSettings,
  onLoadToQueueForm,
  onInspectRun,
  onInspectIP,
  onToast,
}: DeduplicationViewProps) {
  const { tx } = useI18n();
  const qc = useQueryClient();

  const [tenant, setTenant] = useState('all');
  // Default time window: Jam Kerja (yesterday 17:00 WIB -> today 17:00 WIB)
  const [dateRange, setDateRange] = useState<{ from: string; to: string }>(() => getWorkdayRangeWIB());
  const [priority, setPriority] = useState('all');
  const [status, setStatus] = useState<'active_no_fp' | 'all'>('active_no_fp');
  const [includeExcluded, setIncludeExcluded] = useState(false);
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
  const openBlock = activeBlock ?? null;
  const openCategory = activeCategory || 'all';
  const page = Math.max(0, (initialPage ?? 1) - 1);
  const pageSize = 10;
  const isLiteOverview = openBlock !== null;

  const [batchMode, setBatchMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedClusters, setSelectedClusters] = useState<Record<string, SocFeedClusterItem>>({});
  const [activeClusterId, setActiveClusterId] = useState<string | null>(null);

  const [catMenuOpen, setCatMenuOpen] = useState(false);
  const catMenuRef = useRef<HTMLDivElement>(null);

  const [excludeModalOpen, setExcludeModalOpen] = useState(false);
  const [excludeError, setExcludeError] = useState<string | null>(null);

  useEffect(() => {
    if (!catMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (catMenuRef.current && !catMenuRef.current.contains(e.target as Node)) {
        setCatMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setCatMenuOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [catMenuOpen]);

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

  const filterResetKey = [
    workspace,
    tenant,
    dateRange.from,
    dateRange.to,
    priority,
    status,
    includeExcluded,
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
    openBlock ?? '',
    openCategory,
  ].join('|');
  const prevFilterResetKeyRef = useRef(filterResetKey);

  useEffect(() => {
    if (prevFilterResetKeyRef.current !== filterResetKey) {
      prevFilterResetKeyRef.current = filterResetKey;
      if (openBlock !== null && page > 0) {
        onChangeRoute({ block: openBlock, category: openCategory, page: 1, replace: true });
      }
    }
  }, [filterResetKey, openBlock, openCategory, page, onChangeRoute]);

  useEffect(() => {
    setSelectedIds([]);
    setSelectedClusters({});
    setBatchMode(false);
    setActiveClusterId(null);
  }, [workspace]);

  const excludesQ = useQuery({
    queryKey: ['soc-feed', 'excludes', workspace],
    queryFn: () => getSocFeedExcludes(workspace),
    staleTime: 30_000,
  });

  const excludeRules = excludesQ.data?.rules ?? [];
  const activeExcludeRuleCount = useMemo(
    () => excludeRules.filter((r) => r.enabled).length,
    [excludeRules],
  );

  const saveExcludesMut = useMutation({
    mutationFn: (nextRules: SocFeedExcludeRule[]) => saveSocFeedExcludes(workspace, nextRules),
    onSuccess: () => {
      setExcludeError(null);
      setExcludeModalOpen(false);
      void qc.invalidateQueries({ queryKey: ['soc-feed'] });
      onToast('success', tx('Rule Exclude DQL disimpan', 'DQL Exclude rules saved'));
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : tx('Gagal menyimpan rule Exclude DQL', 'Failed to save DQL Exclude rules');
      setExcludeError(msg);
    },
  });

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
      includeExcluded,
      search,
      minLevel,
      maxLevel,
      ruleIdFilter,
      ruleDescFilter,
      actorFilter,
      targetFilter,
      activityFilter,
      minEvents,
      isLiteOverview,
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
        includeExcluded,
        search,
        minLevel,
        maxLevel,
        ruleId: ruleIdFilter,
        ruleDesc: ruleDescFilter,
        actor: actorFilter,
        target: targetFilter,
        activity: activityFilter,
        minEvents,
        lite: isLiteOverview,
      }),
    placeholderData: keepPreviousData,
    staleTime: 25_000,
    refetchIntervalInBackground: false,
    refetchInterval: (q) => {
      const s = q.state.data?.sync;
      if (!s?.stopped && (s?.syncing || s?.hasMore)) return 5_000;
      return sseConnected ? 60_000 : 30_000;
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
      includeExcluded,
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
        includeExcluded,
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
  const excludedCount = overview?.excludedCount ?? 0;

  const allPageSelected =
    clusterItems.length > 0 && clusterItems.every((c) => selectedIds.includes(c.aggregationId));

  const handleOpenBlock = useCallback(
    (blockKey: string, category = 'all') => {
      setCatMenuOpen(false);
      onChangeRoute({ block: blockKey, category, page: 1 });
    },
    [onChangeRoute],
  );

  const handleBackToBento = useCallback(() => {
    setCatMenuOpen(false);
    onChangeRoute({ block: null, category: 'all', page: 1 });
  }, [onChangeRoute]);

  const toggleSelect = useCallback((item: SocFeedClusterItem) => {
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
  }, []);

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

  const syncInlineLabel = !sync
    ? tx('memuat...', 'loading...')
    : !sync.configured
      ? tx('belum dikonfigurasi', 'unconfigured')
      : sync.syncing
        ? tx('syncing...', 'syncing...')
        : sync.stopped
          ? tx('sync dihentikan', 'sync stopped')
          : sync.lastError
            ? tx('sync error', 'sync error')
            : sync.hasMore
              ? tx('menarik data...', 'catching up...')
              : sync.lastSuccessAt
                ? `sync ${relativeTime(sync.lastSuccessAt)} ${tx('lalu', 'ago')}`
                : tx('menunggu sync', 'waiting sync');

  const categoryButtonLabel = useMemo(() => {
    const total = overview?.totalClusters ?? 0;
    if (openBlock === null) return tx(`Bento · ${total.toLocaleString('id-ID')}`, `Bento · ${total.toLocaleString('id-ID')}`);
    if (openBlock === 'all') return tx(`Semua blok ${total.toLocaleString('id-ID')}`, `All blocks ${total.toLocaleString('id-ID')}`);
    const title = activeBlockMeta?.title.split('&')[0].trim() ?? openBlock;
    if (openCategory !== 'all') {
      const catCnt = activeBlockMeta?.categoryCounts?.[openCategory] ?? 0;
      return `${openCategory} ${catCnt.toLocaleString('id-ID')}`;
    }
    return `${title} ${(activeBlockMeta?.clusterCount ?? 0).toLocaleString('id-ID')}`;
  }, [openBlock, openCategory, activeBlockMeta, overview?.totalClusters, tx]);

  const handleLoadSingle = useCallback(
    (cluster: SocFeedClusterItem) => {
      loadToFormMut.mutate([cluster]);
    },
    [loadToFormMut],
  );

  const resetFieldFilters = () => {
    setMinLevel('');
    setMaxLevel('');
    setRuleIdInput('');
    setRuleDescInput('');
    setActorInput('');
    setTargetInput('');
    setActivityInput('');
    setMinEvents('');
  };

  return (
    <div className={`space-y-3 ${selectedIds.length > 0 ? 'pb-20' : 'pb-4'}`}>
      {/* Compact 3-Row Header & Toolbar Card */}
      <div
        data-tour="dedup-filters"
        className="glass-card rounded-xl px-3.5 sm:px-4 py-2.5 space-y-2.5 relative z-20"
      >
        {/* ROW 1: Title + Scope + Inline KPI + Right Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
            <h1 className="text-[19px] sm:text-[21px] font-bold tracking-tight text-[var(--text)] font-display leading-none">
              Deduplication
            </h1>
            <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10.5px] font-bold uppercase bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]">
              {workspace.toUpperCase()} Scope
            </span>
            <span className="text-[11.5px] font-mono-tabular text-[var(--muted)] flex flex-wrap items-center gap-1.5">
              <span>{(overview?.totalRawAlerts ?? 0).toLocaleString('id-ID')}</span>
              <ArrowRight className="w-3 h-3 text-[var(--ws-accent-text)]" aria-hidden="true" />
              <strong className="text-[var(--text)]">
                {(overview?.totalClusters ?? 0).toLocaleString('id-ID')} cluster
              </strong>
              <span className="text-[var(--green)] font-semibold">
                (-{overview?.noiseReductionPct ?? 0}%)
              </span>
              <span>· {syncInlineLabel}</span>
            </span>
            {overview?.dataSource === 'live_api' && (
              <span
                title={
                  overview.liveTruncated
                    ? tx(
                        'Hasil historis API dibatasi agar tetap cepat — persempit rentang waktu atau filter tenant untuk data lebih lengkap.',
                        'Historical API result was capped for responsiveness — narrow the date range or tenant filter for full coverage.',
                      )
                    : tx(
                        'Rentang >24 jam diambil langsung dari Export API (tidak disimpan ke DB).',
                        'Range >24h is fetched live from Export API (not stored in DB).',
                      )
                }
                className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold bg-[var(--indigo-bg)] text-[var(--indigo)] border border-[var(--indigo-line)]"
              >
                {overview.liveTruncated ? tx('Live API (dibatasi)', 'Live API (capped)') : tx('Live API (>24j)', 'Live API (>24h)')}
              </span>
            )}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              disabled={syncMut.isPending || !sync?.configured}
              onClick={() => syncMut.mutate()}
              className="h-[32px] inline-flex items-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncMut.isPending ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>{tx('Sync sekarang', 'Sync now')}</span>
            </button>
            {canStopSync && (
              <button
                type="button"
                disabled={stopSyncMut.isPending}
                onClick={() => stopSyncMut.mutate()}
                title={tx('Hentikan sync', 'Stop sync')}
                aria-label={tx('Hentikan sync', 'Stop sync')}
                className="h-[32px] w-[32px] inline-flex items-center justify-center rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] hover:opacity-90 disabled:opacity-50"
              >
                <Square className="w-3 h-3 fill-current" aria-hidden="true" />
              </button>
            )}
            <button
              type="button"
              title={tx('Segarkan tampilan', 'Refresh view')}
              aria-label={tx('Segarkan tampilan', 'Refresh view')}
              onClick={() => {
                void overviewQ.refetch();
                if (openBlock !== null) void clustersQ.refetch();
              }}
              className="h-[32px] w-[32px] inline-flex items-center justify-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text)] hover:bg-[var(--surface-hover)]"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${overviewQ.isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
            </button>
            {onNavigateSettings && (
              <button
                type="button"
                title={tx('Pengaturan SOC Feed', 'SOC Feed Settings')}
                aria-label={tx('Pengaturan SOC Feed', 'SOC Feed Settings')}
                onClick={onNavigateSettings}
                className="h-[32px] w-[32px] inline-flex items-center justify-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text)] hover:bg-[var(--surface-hover)]"
              >
                <Settings2 className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>

        {/* ROW 2: Search + Tenant + Status + Jam Kerja Picker + Field Filter + Exclude DQL */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search
              className="w-3.5 h-3.5 text-[var(--muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder={tx('Cari rule, IP, host, ID...', 'Search rule, IP, host, ID...')}
              className="w-full h-[34px] pl-8 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>

          <select
            aria-label={tx('Filter Tenant', 'Filter Tenant')}
            value={tenant}
            onChange={(e) => setTenant(e.target.value)}
            className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="all">{tx('Semua tenant', 'All tenants')}</option>
            {(overview?.tenants ?? []).map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <select
            aria-label={tx('Status', 'Status')}
            value={status}
            onChange={(e) => setStatus(e.target.value as 'active_no_fp' | 'all')}
            className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="active_no_fp">{tx('Aktif (tanpa FP)', 'Active (no FP)')}</option>
            <option value="all">{tx('Semua status', 'All statuses')}</option>
          </select>

          <DateTimeRangePicker
            from={dateRange.from}
            to={dateRange.to}
            onChange={setDateRange}
            placeholder={tx('Semua Waktu (WIB)', 'All Time (WIB)')}
          />

          <button
            type="button"
            title={tx('Filter field lanjutan', 'Advanced field filters')}
            onClick={() => setShowAdvancedFilters((v) => !v)}
            className={`h-[34px] px-2.5 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors ${
              showAdvancedFilters || advancedFilterCount > 0
                ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
            }`}
          >
            <Filter className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">{tx('Filter Field', 'Fields')}</span>
            {advancedFilterCount > 0 && (
              <span className="px-1.5 py-0.5 rounded-full text-[10px] bg-[var(--primary-bg)] text-[var(--primary-ink)] font-mono-tabular leading-none">
                {advancedFilterCount}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => {
              setExcludeError(null);
              setExcludeModalOpen(true);
            }}
            className={`h-[34px] px-2.5 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors ${
              activeExcludeRuleCount > 0
                ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
                : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
            }`}
          >
            <FilterX className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Exclude DQL</span>
            {activeExcludeRuleCount > 0 && (
              <span className="px-1.5 py-0.5 rounded-full text-[10px] bg-[var(--amber)]/20 font-mono-tabular leading-none">
                {activeExcludeRuleCount}
              </span>
            )}
          </button>
        </div>

        {/* ROW 3: [Back to Bento] | Priority Pills | Unified Block/Category Dropdown + Exclude Chip | Sort + Batch Select */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--line)]">
          <div className="flex flex-wrap items-center gap-1.5">
            {openBlock !== null && (
              <>
                <button
                  type="button"
                  onClick={handleBackToBento}
                  aria-label={tx('Kembali ke ringkasan', 'Back to overview')}
                  className="h-[28px] px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-[11.5px] font-semibold inline-flex items-center gap-1 hover:bg-[var(--control-hover)] transition-colors shrink-0"
                >
                  <ArrowLeft className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>Back</span>
                </button>
                <span className="hidden sm:block w-px h-5 bg-[var(--line-strong)] mx-0.5" aria-hidden="true" />
              </>
            )}

            {(['P0', 'P1', 'P2', 'P3'] as const).map((p) => {
              const active = priority === p;
              return (
                <button
                  key={p}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setPriority(active ? 'all' : p)}
                  className={`h-[28px] px-2.5 rounded-full text-[11px] font-mono-tabular font-semibold border transition-colors ${
                    active
                      ? `${priorityBadgeCls(p)} ring-2 ring-[var(--ws-accent)]/60`
                      : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {p} {(overview?.priorityCounts?.[p] ?? 0).toLocaleString('id-ID')}
                </button>
              );
            })}

            <span className="hidden sm:block w-px h-5 bg-[var(--line-strong)] mx-1" aria-hidden="true" />

            {/* Unified Hierarchical Block / Subcategory Dropdown */}
            <div ref={catMenuRef} className="relative">
              <button
                type="button"
                aria-expanded={catMenuOpen}
                onClick={() => setCatMenuOpen((v) => !v)}
                className={`h-[28px] px-2.5 rounded-lg border text-[11.5px] font-semibold inline-flex items-center gap-1.5 transition-colors ${
                  openBlock !== null
                    ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                    : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                }`}
              >
                {openBlock === null && <LayoutGrid className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
                <span className="max-w-[200px] truncate">{categoryButtonLabel}</span>
                <ChevronDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              </button>

              {catMenuOpen && (
                <div className="mecoptera-pop-in absolute left-0 mt-1.5 z-50 w-[290px] max-h-[400px] overflow-y-auto rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl p-1.5 space-y-0.5">
                  <button
                    type="button"
                    onClick={handleBackToBento}
                    className={`w-full px-2.5 py-1.5 rounded-lg text-left text-xs flex items-center justify-between gap-2 ${
                      openBlock === null
                        ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                        : 'text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <LayoutGrid className="w-3.5 h-3.5" aria-hidden="true" />
                      {tx('Ringkasan Bento (6 Blok)', 'Bento Overview (6 Blocks)')}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleOpenBlock('all', 'all')}
                    className={`w-full px-2.5 py-1.5 rounded-lg text-left text-xs flex items-center justify-between gap-2 ${
                      openBlock === 'all'
                        ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                        : 'text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                    }`}
                  >
                    <span>{tx('Semua blok / semua', 'All blocks / all')}</span>
                    <span className="font-mono-tabular text-[11px] opacity-80">
                      {(overview?.totalClusters ?? 0).toLocaleString('id-ID')}
                    </span>
                  </button>

                  <div className="my-1 border-t border-[var(--line)]" />

                  {blocks.map((b) => {
                    const isBlockActive = openBlock === b.blockKey;
                    const cats = Object.entries(b.categoryCounts ?? {}).sort((a, z) => z[1] - a[1]);
                    return (
                      <div key={b.blockKey} className="space-y-0.5">
                        <button
                          type="button"
                          onClick={() => handleOpenBlock(b.blockKey, 'all')}
                          className={`w-full px-2.5 py-1.5 rounded-lg text-left text-xs flex items-center justify-between gap-2 ${
                            isBlockActive && openCategory === 'all'
                              ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                              : isBlockActive
                                ? 'text-[var(--ws-accent-text)] font-semibold hover:bg-[var(--surface-hover)]'
                                : 'text-[var(--text)] hover:bg-[var(--surface-hover)]'
                          }`}
                        >
                          <span className="truncate">{b.title}</span>
                          <span className="font-mono-tabular text-[11px] opacity-80 shrink-0">
                            {b.clusterCount.toLocaleString('id-ID')}
                          </span>
                        </button>
                        {isBlockActive && cats.length > 0 && (
                          <div className="pl-4 pr-1 space-y-0.5 pb-1">
                            {cats.map(([label, cnt]) => {
                              const catActive = openCategory === label;
                              return (
                                <button
                                  key={label}
                                  type="button"
                                  onClick={() => handleOpenBlock(b.blockKey, catActive ? 'all' : label)}
                                  className={`w-full px-2 py-1 rounded-md text-left text-[11.5px] flex items-center justify-between gap-2 ${
                                    catActive
                                      ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold'
                                      : 'text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                                  }`}
                                >
                                  <span className="truncate">{label}</span>
                                  <span className="font-mono-tabular text-[10.5px] opacity-85 shrink-0">
                                    {cnt.toLocaleString('id-ID')}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Excluded count inspection toggle chip */}
            {(excludedCount > 0 || includeExcluded) && (
              <button
                type="button"
                aria-pressed={includeExcluded}
                onClick={() => setIncludeExcluded((v) => !v)}
                title={
                  includeExcluded
                    ? tx('Klik untuk menyembunyikan lagi cluster yang ter-exclude', 'Click to hide excluded clusters again')
                    : tx('Klik untuk inspeksi sementara cluster yang ter-exclude', 'Click to temporarily inspect excluded clusters')
                }
                className={`h-[28px] px-2.5 rounded-full text-[11px] font-mono-tabular font-semibold border transition-colors ${
                  includeExcluded
                    ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] ring-2 ring-[var(--amber)]/40'
                    : 'border-[var(--amber-line)] bg-[var(--surface-2)] text-[var(--amber)] hover:bg-[var(--amber-bg)]'
                }`}
              >
                {includeExcluded
                  ? tx(`Menampilkan ${excludedCount} excluded`, `Showing ${excludedCount} excluded`)
                  : tx(`${excludedCount} di-exclude`, `${excludedCount} excluded`)}
              </button>
            )}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <select
              aria-label={tx('Urutkan', 'Sort by')}
              value={sortOption}
              onChange={(e) =>
                setSortOption(
                  e.target.value as 'window_desc' | 'level_desc' | 'events_desc' | 'tenant_asc',
                )
              }
              className="h-[28px] px-2 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[11px] font-medium text-[var(--text)]"
            >
              <option value="window_desc">{tx('Terbaru', 'Latest')}</option>
              <option value="level_desc">{tx('Level tertinggi', 'Highest level')}</option>
              <option value="events_desc">{tx('Events terbanyak', 'Most events')}</option>
              <option value="tenant_asc">{tx('Tenant A–Z', 'Tenant A–Z')}</option>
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
                  if (openBlock === null) onChangeRoute({ block: 'all', category: 'all', page: 1 });
                }
              }}
              className={`h-[28px] px-2.5 rounded-lg border text-[11px] font-semibold transition-colors ${
                batchMode
                  ? 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
                  : 'border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
              }`}
            >
              {batchMode ? tx('Batal batch', 'Cancel batch') : tx('Pilih batch', 'Batch select')}
            </button>
          </div>
        </div>

        {/* Clean Expanded Field Filter Panel (#10) */}
        {(showAdvancedFilters || advancedFilterCount > 0) && (
          <div className="pt-3 border-t border-[var(--line)] space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-semibold text-[var(--muted)] mr-1">
                  {tx('Preset Level:', 'Level Preset:')}
                </span>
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
                      className={`h-[26px] px-2.5 rounded-full text-[11px] font-semibold border transition-colors ${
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
                  onClick={resetFieldFilters}
                  className="h-[26px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[11px] font-semibold inline-flex items-center gap-1 text-[var(--text-2)] hover:text-[var(--text)]"
                >
                  <RotateCcw className="w-3 h-3" aria-hidden="true" />
                  {tx('Reset Field', 'Reset Fields')}
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="space-y-1">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">
                  Rule Level (Min – Max)
                </span>
                <div className="grid grid-cols-2 gap-1.5">
                  <input
                    type="number"
                    min={0}
                    max={20}
                    value={minLevel}
                    onChange={(e) => setMinLevel(e.target.value)}
                    placeholder="Min"
                    className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
                  />
                  <input
                    type="number"
                    min={0}
                    max={20}
                    value={maxLevel}
                    onChange={(e) => setMaxLevel(e.target.value)}
                    placeholder="Max"
                    className="h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
                  />
                </div>
              </div>

              <label className="space-y-1 block">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">Rule ID</span>
                <input
                  type="text"
                  value={ruleIdInput}
                  onChange={(e) => setRuleIdInput(e.target.value)}
                  placeholder="mis. 31104"
                  className="w-full h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
                />
              </label>

              <label className="space-y-1 block sm:col-span-2">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">
                  {tx('Deskripsi Rule', 'Rule Description')}
                </span>
                <input
                  type="text"
                  value={ruleDescInput}
                  onChange={(e) => setRuleDescInput(e.target.value)}
                  placeholder={tx('mis. SQL injection attempt', 'e.g. SQL injection attempt')}
                  className="w-full h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text)]"
                />
              </label>

              <label className="space-y-1 block">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">
                  Actor / Source IP
                </span>
                <input
                  type="text"
                  value={actorInput}
                  onChange={(e) => setActorInput(e.target.value)}
                  placeholder="mis. 198.51.100.*"
                  className="w-full h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
                />
              </label>

              <label className="space-y-1 block">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">
                  Target / Host
                </span>
                <input
                  type="text"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  placeholder="mis. web-01"
                  className="w-full h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
                />
              </label>

              <label className="space-y-1 block">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">
                  {tx('Kategori / Activity', 'Category / Activity')}
                </span>
                <input
                  type="text"
                  value={activityInput}
                  onChange={(e) => setActivityInput(e.target.value)}
                  placeholder="mis. Web Attack"
                  className="w-full h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-[var(--text)]"
                />
              </label>

              <label className="space-y-1 block">
                <span className="block text-[10.5px] font-semibold text-[var(--muted)]">
                  Min Raw Events
                </span>
                <input
                  type="number"
                  min={1}
                  value={minEvents}
                  onChange={(e) => setMinEvents(e.target.value)}
                  placeholder="mis. 10"
                  className="w-full h-[34px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[var(--text)]"
                />
              </label>
            </div>
          </div>
        )}
      </div>

      {/* Sync error banner */}
      {sync?.lastError && (
        <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] px-4 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--rose)]">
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
            className="h-[28px] px-2.5 rounded-lg border border-[var(--rose-line)] bg-[var(--surface)] text-[var(--rose)] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            {tx('Coba Sync Lagi', 'Retry Sync')}
          </button>
        </div>
      )}

      {/* Unconfigured onboarding banner */}
      {sync && !sync.configured && (
        <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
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
              className="h-[32px] px-3 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold"
            >
              {tx('Buka Pengaturan', 'Open Settings')}
            </button>
          )}
        </div>
      )}

      {/* Main Content: Symmetric 6-Block Bento Overview OR Equal-Height Split-View Triage */}
      <div data-tour="dedup-bento">
        {openBlock === null ? (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {overviewQ.isLoading && blocks.length === 0
              ? Array.from({ length: 6 }).map((_, i) => (
                  <div
                    key={i}
                    className="glass-card h-[296px] rounded-xl animate-pulse"
                  />
                ))
              : blocks.map((b) => (
                  <DedupBentoCard key={b.blockKey} block={b} onOpenBlock={handleOpenBlock} />
                ))}
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
            {/* Left Pane: Fixed Equal-Height Dedup Cluster List */}
            <div className="lg:col-span-5 glass-card rounded-xl [contain:layout_style_paint] overflow-hidden flex flex-col lg:h-[clamp(560px,calc(100dvh-235px),720px)]">
              <div className="shrink-0 h-10 px-3.5 bg-[var(--surface-2)] border-b border-[var(--line)] flex items-center justify-between gap-2 text-xs">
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

              <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-[var(--line)]">
                {clustersQ.isLoading && clusterItems.length === 0 ? (
                  <div className="p-4 space-y-2.5">
                    {[0, 1, 2, 3, 4].map((i) => (
                      <div key={i} className="h-[74px] rounded-lg bg-[var(--surface-2)] animate-pulse" />
                    ))}
                  </div>
                ) : clusterItems.length === 0 ? (
                  <div className="h-full min-h-[200px] flex items-center justify-center px-4 text-center text-xs text-[var(--muted)]">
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
                        className={`px-3.5 py-2.5 flex items-start gap-2.5 cursor-pointer transition-colors ${
                          isActive
                            ? 'bg-[var(--ws-accent-soft)]'
                            : isSelected
                              ? 'bg-[var(--ws-accent-soft)]/55'
                              : c.excluded
                                ? 'bg-[var(--amber-bg)]/30 hover:bg-[var(--amber-bg)]/50 opacity-85'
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
                              <span className="px-1.5 py-0.5 rounded border border-[var(--line)] bg-[var(--control)] font-mono-tabular text-[9.5px] font-semibold text-[var(--text-2)] truncate max-w-[110px]">
                                {catLabel}
                              </span>
                              {c.excluded && (
                                <span
                                  title={c.excludedBy?.join(', ') || 'Excluded'}
                                  className="px-1.5 py-0.5 rounded border border-[var(--amber-line)] bg-[var(--amber-bg)] font-mono-tabular text-[9px] font-semibold text-[var(--amber)]"
                                >
                                  Excluded
                                </span>
                              )}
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
                              {c.actor || '-'} → {c.target || '-'}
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

              {/* Fixed Bottom Pagination (always pinned so Left & Right bottom edges match!) */}
              <div className="shrink-0 mt-auto border-t border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2 flex items-center justify-between text-[11px]">
                <span className="text-[var(--muted)] font-mono-tabular">
                  {tx('Hal', 'Page')} {Math.min(page + 1, totalPages)} / {totalPages}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={page === 0}
                    onClick={() =>
                      onChangeRoute({
                        block: openBlock,
                        category: openCategory,
                        page: Math.max(1, page),
                      })
                    }
                    className="h-[26px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-semibold disabled:opacity-40"
                  >
                    {tx('Sebelumnya', 'Prev')}
                  </button>
                  <button
                    type="button"
                    disabled={page + 1 >= totalPages}
                    onClick={() =>
                      onChangeRoute({
                        block: openBlock,
                        category: openCategory,
                        page: page + 2,
                      })
                    }
                    className="h-[26px] px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface)] font-semibold disabled:opacity-40"
                  >
                    {tx('Berikutnya', 'Next')}
                  </button>
                </div>
              </div>
            </div>

            {/* Right Pane: Equal-Height Inline Forensics & Raw JSON Inspector */}
            <div className="lg:col-span-7">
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
        )}
      </div>

      {/* Modular Per-Tenant DQL Exclude Modal */}
      <DedupExcludeModal
        open={excludeModalOpen}
        workspace={workspace}
        tenants={overview?.tenants ?? []}
        rules={excludeRules}
        saving={saveExcludesMut.isPending}
        errorText={excludeError}
        onSave={(nextRules) => saveExcludesMut.mutate(nextRules)}
        onClose={() => {
          setExcludeError(null);
          setExcludeModalOpen(false);
        }}
      />

      {/* Sticky Multi-Select Batch Action Bar */}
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
