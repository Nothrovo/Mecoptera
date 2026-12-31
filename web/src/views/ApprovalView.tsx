import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowDownWideNarrow,
  ArrowUpNarrowWide,
  Ban,
  BookMarked,
  CheckCircle2,
  ChevronDown,
  Clock,
  Copy,
  Download,
  Edit3,
  ExternalLink,
  Eye,
  FileText,
  Filter,
  Mail,
  Maximize2,
  Minimize2,
  MoreHorizontal,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Sparkles,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  cancelApproval,
  checkApprovalDeadlines,
  decideApproval,
  deleteApproval,
  discoverGPUModels,
  getApproval,
  getStudioOverview,
  listApprovals,
  listGPUs,
  listPresets,
  listUserDirectory,
  purgeApprovals,
  reopenApproval,
  reportDocxUrl,
  reportPdfUrl,
  retryDeliveryChannel,
  suggestRecommendations,
  syncApprovalClassification,
  updateApprovalInline,
  type RecommendationItem,
} from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { resolveCaseAttackerIPs } from '../lib/markdown';
import { buildIrisCaseUrl, formatIrisID } from '../lib/numbering';
import { formatDurationCompact, formatTimestampWIB } from '../lib/timing';
import type { SSERevisionProgress } from '../lib/sse';
import { useDebouncedValue } from '../lib/useDebouncedValue';
import { useI18n } from '../lib/i18n';
import { DateTimeRangePicker } from '../components/ui/DateTimeRangePicker';
import { PurgeConfirmModal } from '../components/ui/PurgeConfirmModal';
import { RecommendationPickerModal } from '../components/ui/RecommendationPickerModal';
import { ReportPreviewModal } from '../components/ui/ReportPreviewModal';
import {
  EmptyState,
  NativeDialog,
  PaginationBar,
  SafeMarkdown,
  SectionCard,
  SeverityBadge,
  SourceEngineBadge,
  StatusPill,
} from '../components/ui/Primitives';

const REVISION_SECTIONS: ReadonlyArray<{ id: string; labelId: string; labelEn: string }> = [
  { id: 'header', labelId: 'Header', labelEn: 'Header' },
  { id: 'sec1', labelId: '1. Ringkasan', labelEn: '1. Summary' },
  { id: 'sec2', labelId: '2. Detail Alert', labelEn: '2. Alert Details' },
  { id: 'sec3', labelId: '3. Kronologi', labelEn: '3. Timeline' },
  { id: 'sec4', labelId: '4. IoA & IoC', labelEn: '4. IoA & IoC' },
  { id: 'sec5', labelId: '5. Analisis Teknis', labelEn: '5. Technical Analysis' },
  { id: 'sec6', labelId: '6. Dampak Bisnis', labelEn: '6. Business Impact' },
  { id: 'sec7', labelId: '7. Rekomendasi', labelEn: '7. Recommendations' },
  { id: 'sec8', labelId: '8. Kesimpulan', labelEn: '8. Conclusion' },
];
const NARRATIVE_SECTION_IDS = ['sec1', 'sec5', 'sec6', 'sec7', 'sec8'];

type SortByKey = 'time' | 'case' | 'severity';
type SortDirKey = 'desc' | 'asc';
type ApprovalStatusTab = 'pending' | 'all' | 'approved' | 'rejected' | 'expired' | 'cancelled';

function normalizeApprovalStatusTab(raw?: string): ApprovalStatusTab {
  switch ((raw || '').toLowerCase().trim()) {
    case 'all':
    case 'approved':
    case 'rejected':
    case 'expired':
    case 'cancelled':
    case 'pending':
      return raw!.toLowerCase().trim() as ApprovalStatusTab;
    default:
      return 'pending';
  }
}

function defaultCreatorForStatus(st: ApprovalStatusTab, userId?: string): string {
  return userId && (st === 'pending' || st === 'rejected') ? 'others' : 'all';
}

export function ApprovalView({
  workspace,
  irisBaseUrl,
  irisApiVersion,
  currentUserId,
  initialApprovalId,
  initialPage = 1,
  initialStatus,
  onSelectApprovalId,
  onNavigateState,
  onInspectRun,
  onInspectIP,
  onSendEmail,
  onRepeatCase,
  onToast,
}: {
  workspace: 'asoc' | 'soc' | 'poc';
  irisBaseUrl?: string;
  irisApiVersion?: 'v2' | 'v3';
  currentUserId?: string;
  initialApprovalId?: string;
  initialPage?: number;
  initialStatus?: string;
  onSelectApprovalId?: (id: string | null) => void;
  onNavigateState?: (opts: { approvalId?: string; approvalStatus?: string; page?: number; replace?: boolean }) => void;
  onInspectRun?: (runId: string) => void;
  onInspectIP: (ip: string) => void;
  onSendEmail?: (target: { source: 'history' | 'approval'; id: string }) => void;
  onRepeatCase?: (meta: { workspace: string; tenant?: string; ticketNumber?: string; irisCaseId?: string }) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const { tx, locale, lang } = useI18n();
  const qc = useQueryClient();
  const [statusFilter, setStatusFilter] = useState<ApprovalStatusTab>(() => normalizeApprovalStatusTab(initialStatus));
  const [searchQ, setSearchQ] = useState('');
  const debouncedSearchQ = useDebouncedValue(searchQ, 300);
  const [tenantFilter, setTenantFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [classificationFilter, setClassificationFilter] = useState('all');
  const [creatorFilter, setCreatorFilter] = useState(() =>
    initialApprovalId ? 'all' : defaultCreatorForStatus(normalizeApprovalStatusTab(initialStatus), currentUserId),
  );
  const creatorTouchedRef = useRef(Boolean(initialApprovalId));
  const [range, setRange] = useState<{ from: string; to: string }>({ from: '', to: '' });
  const [sortBy, setSortBy] = useState<SortByKey>('time');
  const [sortDir, setSortDir] = useState<SortDirKey>('desc');
  const [filterOpen, setFilterOpen] = useState(false);
  const filterPopRef = useRef<HTMLDivElement>(null);

  const [page, setPage] = useState(() => Math.max(1, initialPage));
  const [pageSize, setPageSize] = useState(10);
  const [selectedId, setSelectedId] = useState<string | null>(initialApprovalId ?? null);
  const selfSelectedIdRef = useRef<string | null>(null);
  const prevInitialStatusRef = useRef<string | undefined>(initialStatus);

  const selectApprovalItem = (id: string | null) => {
    selfSelectedIdRef.current = id;
    setSelectedId(id);
    onSelectApprovalId?.(id);
  };
  const prevFiltersRef = useRef({
    workspace,
    statusFilter,
    searchQ: debouncedSearchQ,
    tenantFilter,
    severityFilter,
    classificationFilter,
    creatorFilter,
    from: range.from,
    to: range.to,
    sortBy,
    sortDir,
    pageSize,
  });

  const [editing, setEditing] = useState(false);
  const [enlarged, setEnlarged] = useState(false);
  const [pdfPreviewOpen, setPdfPreviewOpen] = useState(false);
  const [draftMD, setDraftMD] = useState('');
  const [draftCls, setDraftCls] = useState('True Positive');
  const [draftSev, setDraftSev] = useState('Medium');
  const [reason, setReason] = useState('');
  const [revisionSections, setRevisionSections] = useState<string[]>([]);
  const [revPanelOpen, setRevPanelOpen] = useState(false);
  const [recApplyOpen, setRecApplyOpen] = useState(false);
  const [recAiPickerOpen, setRecAiPickerOpen] = useState(false);
  const [attachedRecs, setAttachedRecs] = useState<RecommendationItem[]>([]);
  const [revGpuId, setRevGpuId] = useState<string>('');
  const [revModel, setRevModel] = useState<string>('');
  const [revProgress, setRevProgress] = useState<SSERevisionProgress | null>(null);
  const revClearTimerRef = useRef<number | null>(null);

  const toggleRevisionSection = (id: string) => {
    setRevisionSections((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleAttachedRec = (item: RecommendationItem) => {
    setAttachedRecs((prev) => {
      const exists = prev.some((r) => r.id === item.id);
      if (exists) return prev.filter((r) => r.id !== item.id);
      setRevisionSections((secs) => (secs.includes('sec7') ? secs : [...secs, 'sec7']));
      return [...prev, item];
    });
  };

  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [cancelTargetId, setCancelTargetId] = useState<string | null>(null);
  const [reopenModalOpen, setReopenModalOpen] = useState(false);
  const [reopenReason, setReopenReason] = useState('');
  const [purgeOpen, setPurgeOpen] = useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [showAllIPs, setShowAllIPs] = useState(false);
  const moreMenuRef = useRef<HTMLDivElement>(null);

  const studioQ = useQuery({ queryKey: ['studio-overview'], queryFn: getStudioOverview, staleTime: 60_000 });
  const usersQ = useQuery({ queryKey: ['users-directory'], queryFn: listUserDirectory, staleTime: 60_000 });
  const gpusQ = useQuery({ queryKey: ['gpus'], queryFn: listGPUs, staleTime: 60_000 });
  const presetsQ = useQuery({ queryKey: ['presets'], queryFn: listPresets, staleTime: 60_000 });
  const tenants = useMemo(() => {
    const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === workspace);
    if (wp) return wp.tenants ?? [];
    return [];
  }, [studioQ.data, workspace]);

  useEffect(() => {
    setPage(Math.max(1, initialPage));
  }, [initialPage]);

  useEffect(() => {
    if (initialStatus !== undefined && prevInitialStatusRef.current !== initialStatus) {
      prevInitialStatusRef.current = initialStatus;
      const next = normalizeApprovalStatusTab(initialStatus);
      setStatusFilter(next);
      const nextTouched = Boolean(initialApprovalId);
      creatorTouchedRef.current = nextTouched;
      setCreatorFilter(nextTouched ? 'all' : defaultCreatorForStatus(next, currentUserId));
    }
  }, [initialStatus, currentUserId]);

  useEffect(() => {
    if (!creatorTouchedRef.current) {
      setCreatorFilter(defaultCreatorForStatus(statusFilter, currentUserId));
    }
  }, [currentUserId, statusFilter]);

  useEffect(() => {
    if (!initialApprovalId) return;
    if (selfSelectedIdRef.current === initialApprovalId) {
      selfSelectedIdRef.current = null;
      return;
    }
    creatorTouchedRef.current = true;
    setCreatorFilter('all');
    setSelectedId(initialApprovalId);
  }, [initialApprovalId]);

  useEffect(() => {
    setRevisionSections([]);
    setAttachedRecs([]);
    setRevPanelOpen(false);
    setRecApplyOpen(false);
    setRecAiPickerOpen(false);
  }, [selectedId]);

  useEffect(() => {
    const prev = prevFiltersRef.current;
    const wsChanged = prev.workspace !== workspace;
    const filtersChanged =
      wsChanged ||
      prev.statusFilter !== statusFilter ||
      prev.searchQ !== debouncedSearchQ ||
      prev.tenantFilter !== tenantFilter ||
      prev.severityFilter !== severityFilter ||
      prev.classificationFilter !== classificationFilter ||
      prev.creatorFilter !== creatorFilter ||
      prev.from !== range.from ||
      prev.to !== range.to ||
      prev.sortBy !== sortBy ||
      prev.sortDir !== sortDir ||
      prev.pageSize !== pageSize;
    prevFiltersRef.current = {
      workspace,
      statusFilter,
      searchQ: debouncedSearchQ,
      tenantFilter,
      severityFilter,
      classificationFilter,
      creatorFilter,
      from: range.from,
      to: range.to,
      sortBy,
      sortDir,
      pageSize,
    };
    if (wsChanged) {
      setTenantFilter('all');
    }
    if (filtersChanged && page !== 1) {
      setPage(1);
    }
  }, [
    workspace,
    statusFilter,
    debouncedSearchQ,
    tenantFilter,
    severityFilter,
    classificationFilter,
    creatorFilter,
    range.from,
    range.to,
    sortBy,
    sortDir,
    pageSize,
    page,
  ]);

  useEffect(() => {
    if (!filterOpen) return;
    const onDown = (e: MouseEvent) => {
      if (filterPopRef.current && !filterPopRef.current.contains(e.target as Node)) {
        setFilterOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setFilterOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [filterOpen]);

  useEffect(() => {
    setMoreMenuOpen(false);
    setShowAllIPs(false);
  }, [selectedId, enlarged]);

  useEffect(() => {
    if (!moreMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setMoreMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMoreMenuOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [moreMenuOpen]);

  const listQ = useQuery({
    queryKey: [
      'approvals',
      'list',
      workspace,
      statusFilter,
      debouncedSearchQ,
      tenantFilter,
      severityFilter,
      classificationFilter,
      creatorFilter,
      range.from,
      range.to,
      sortBy,
      sortDir,
      page,
      pageSize,
    ],
    queryFn: () =>
      listApprovals({
        workspace,
        status: statusFilter,
        q: debouncedSearchQ,
        tenant: tenantFilter,
        severity: severityFilter,
        classification: classificationFilter,
        creator: creatorFilter,
        from: range.from,
        to: range.to,
        sortBy,
        sortDir,
        limit: pageSize,
        offset: (page - 1) * pageSize,
        summary: true,
      }),
    placeholderData: keepPreviousData,
    staleTime: statusFilter === 'pending' ? 15_000 : 60_000,
    gcTime: 10 * 60_000,
    refetchOnWindowFocus: false,
    refetchInterval: statusFilter === 'pending' ? 30_000 : false,
  });

  const activeFilterCount =
    (tenantFilter !== 'all' ? 1 : 0) +
    (severityFilter !== 'all' ? 1 : 0) +
    (classificationFilter !== 'all' ? 1 : 0) +
    (creatorFilter !== 'all' ? 1 : 0) +
    (range.from || range.to ? 1 : 0);

  const resetAllFilters = () => {
    creatorTouchedRef.current = true;
    setTenantFilter('all');
    setSeverityFilter('all');
    setClassificationFilter('all');
    setCreatorFilter('all');
    setRange({ from: '', to: '' });
    setSortBy('time');
    setSortDir('desc');
  };

  const quickSortLabel = useMemo(() => {
    if (sortBy === 'case') return sortDir === 'asc' ? tx('IRIS: Kecil -> Besar', 'IRIS: Asc') : tx('IRIS: Besar -> Kecil', 'IRIS: Desc');
    if (sortBy === 'severity') return sortDir === 'desc' ? tx('Severity: Tertinggi', 'Severity: Highest') : tx('Severity: Terendah', 'Severity: Lowest');
    return sortDir === 'desc' ? tx('Waktu: Terbaru -> Terlama', 'Time: Newest') : tx('Waktu: Terlama -> Terbaru', 'Time: Oldest');
  }, [sortBy, sortDir, tx]);

  const items = listQ.data?.items ?? [];
  const total = listQ.data?.total ?? items.length;
  const activeId = selectedId && items.some((x) => x.id === selectedId) ? selectedId : items[0]?.id ?? null;

  useEffect(() => {
    if (page * pageSize >= total) return;
    const nextPage = page + 1;
    void qc.prefetchQuery({
      queryKey: [
        'approvals',
        'list',
        workspace,
        statusFilter,
        debouncedSearchQ,
        tenantFilter,
        severityFilter,
        classificationFilter,
        creatorFilter,
        range.from,
        range.to,
        sortBy,
        sortDir,
        nextPage,
        pageSize,
      ],
      queryFn: () =>
        listApprovals({
          workspace,
          status: statusFilter,
          q: debouncedSearchQ,
          tenant: tenantFilter,
          severity: severityFilter,
          classification: classificationFilter,
          creator: creatorFilter,
          from: range.from,
          to: range.to,
          sortBy,
          sortDir,
          limit: pageSize,
          offset: (nextPage - 1) * pageSize,
          summary: true,
        }),
      staleTime: statusFilter === 'pending' ? 15_000 : 60_000,
    });
  }, [
    qc,
    page,
    pageSize,
    total,
    workspace,
    statusFilter,
    debouncedSearchQ,
    tenantFilter,
    severityFilter,
    classificationFilter,
    creatorFilter,
    range.from,
    range.to,
    sortBy,
    sortDir,
  ]);

  const detailQ = useQuery({
    queryKey: ['approvals', 'detail', activeId],
    queryFn: () => getApproval(activeId!),
    enabled: Boolean(activeId),
    staleTime: (q) => {
      const st = q.state.data?.approval?.status;
      return st === 'pending' || st === 'revising' || st === 'rejected' || st === 'denied' ? 15_000 : 5 * 60_000;
    },
    gcTime: 15 * 60_000,
    refetchOnWindowFocus: false,
    retry: 1,
  });

  const detail = detailQ.data?.approval ?? items.find((x) => x.id === activeId) ?? null;

  useEffect(() => {
    if (detail) {
      setDraftMD(detail.data?.reportMarkdown ?? (detail.data?.markdown as string) ?? '');
      setDraftCls((detail.data?.classification as string) || 'True Positive');
      setDraftSev(detail.severity || 'Medium');
      setEditing(false);
      setReason('');
    }
  }, [detail?.id, detail?.revisionCount, detailQ.data?.approval?.updatedAt]);

  useEffect(() => {
    const rawGpu = typeof detail?.data?.gpuHostId === 'string' ? detail.data.gpuHostId.trim() : '';
    const firstGpu = gpusQ.data?.items?.[0]?.id ?? '';
    setRevGpuId(rawGpu || firstGpu);
    setRevModel('');
  }, [detail?.id, gpusQ.data?.items]);

  const effectiveRevGpu = revGpuId || (typeof detail?.data?.gpuHostId === 'string' ? detail.data.gpuHostId : '') || gpusQ.data?.items?.[0]?.id || '';
  const gpuModelsQ = useQuery({
    queryKey: ['gpu-models', effectiveRevGpu],
    queryFn: () => discoverGPUModels(effectiveRevGpu),
    enabled: Boolean(revPanelOpen && activeId && effectiveRevGpu),
    staleTime: 30_000,
  });

  const revSuggestQ = useQuery({
    queryKey: ['recommendations', 'suggest', detail?.id ?? ''],
    queryFn: () => suggestRecommendations({ approvalId: detail!.id }),
    enabled: Boolean(revPanelOpen && detail?.id),
    staleTime: 20_000,
  });

  const applyRecMut = useMutation({
    mutationFn: (nextMarkdown: string) => updateApprovalInline(detail!.id, { reportMarkdown: nextMarkdown }),
    onSuccess: (res) => {
      setRecApplyOpen(false);
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      const dataObj = (res?.approval?.data as Record<string, unknown> | undefined) ?? {};
      const hasGdoc = Boolean(dataObj.lastGdocUrl);
      const gdocWarn = typeof dataObj.lastGdocWarning === 'string' ? dataObj.lastGdocWarning.trim() : '';
      onToast(
        'success',
        hasGdoc
          ? tx('Rekomendasi Seksi 7 diterapkan & tersinkron ke DFIR-IRIS + Google Doc', 'Section 7 recommendations applied & synced to DFIR-IRIS + Google Doc')
          : tx('Rekomendasi Seksi 7 diterapkan & tersinkron ke DFIR-IRIS', 'Section 7 recommendations applied & synced to DFIR-IRIS'),
      );
      if (gdocWarn) onToast('info', gdocWarn);
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal menerapkan Seksi 7', 'Failed to apply Section 7')),
  });

  const defaultRevModelLabel = useMemo(() => {
    const presets = presetsQ.data?.items ?? [];
    const matching = presets.filter((p) => p.gpuHostId.toLowerCase() === effectiveRevGpu.toLowerCase());
    const chosen = matching.find((p) => p.isDefault) ?? matching[0];
    const st3Model = chosen?.stages?.stage3?.model?.trim();
    return st3Model || 'Default Preset GPU';
  }, [presetsQ.data?.items, effectiveRevGpu]);

  useEffect(() => {
    const handler = (ev: Event) => {
      const ce = ev as CustomEvent<SSERevisionProgress>;
      const prog = ce.detail;
      if (!prog || !detail?.id || prog.approvalId !== detail.id) return;
      if (revClearTimerRef.current) {
        window.clearTimeout(revClearTimerRef.current);
        revClearTimerRef.current = null;
      }
      setRevProgress(prog);
      if (prog.stage === 'done' || prog.stage === 'failed') {
        revClearTimerRef.current = window.setTimeout(() => {
          setRevProgress((cur) => (cur?.approvalId === prog.approvalId && (cur.stage === 'done' || cur.stage === 'failed') ? null : cur));
        }, prog.stage === 'done' ? 900 : 1800);
      }
    };
    window.addEventListener('mecoptera:revision-progress', handler);
    return () => {
      window.removeEventListener('mecoptera:revision-progress', handler);
    };
  }, [detail?.id]);

  useEffect(() => {
    setRevProgress((cur) => (cur && detail?.id && cur.approvalId === detail.id ? cur : null));
  }, [detail?.id]);

  useEffect(() => {
    if (!enlarged) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setEnlarged(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [enlarged]);

  const inlineMut = useMutation({
    mutationFn: () =>
      updateApprovalInline(detail!.id, {
        reportMarkdown: draftMD,
        classification: draftCls,
        severity: draftSev,
      }),
    onSuccess: (res) => {
      setEditing(false);
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      const dataObj = (res?.approval?.data as Record<string, unknown> | undefined) ?? {};
      const hasGdoc = Boolean(dataObj.lastGdocUrl);
      const gdocWarn = typeof dataObj.lastGdocWarning === 'string' ? dataObj.lastGdocWarning.trim() : '';
      onToast(
        'success',
        hasGdoc
          ? tx('Perubahan Markdown & klasifikasi tersinkron ke DFIR-IRIS + Google Doc', 'Markdown & classification synced to DFIR-IRIS + Google Doc')
          : tx('Perubahan Markdown & klasifikasi tersinkron ke DFIR-IRIS', 'Markdown & classification synced to DFIR-IRIS'),
      );
      if (gdocWarn) {
        onToast('info', gdocWarn);
      }
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal update inline', 'Inline update failed')),
  });

  const quickClsMut = useMutation({
    mutationFn: ({ id, classification }: { id: string; classification: string }) =>
      syncApprovalClassification(id, { classification }),
    onSuccess: (_res, vars) => {
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      onToast('success', tx(`Klasifikasi diubah ke ${vars.classification} & disinkronkan ke DFIR-IRIS`, `Classification changed to ${vars.classification} & synced to DFIR-IRIS`));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal sinkron klasifikasi', 'Failed to sync classification')),
  });

  const decideMut = useMutation({
    mutationFn: (args: { decision: 'approve' | 'reject' | 'revise'; reviseWithAi?: boolean; sections?: string[] }) => {
      if (args.reviseWithAi && detail?.id) {
        if (revClearTimerRef.current) {
          window.clearTimeout(revClearTimerRef.current);
          revClearTimerRef.current = null;
        }
        setRevProgress({
          approvalId: detail.id,
          percent: 3,
          stage: 'starting',
          message: tx('Mengirim permintaan revisi AI...', 'Sending AI revision request...'),
          gpu: effectiveRevGpu || undefined,
          model: revModel || defaultRevModelLabel,
          sections: args.sections,
        });
      }
      return decideApproval(detail!.id, {
        decision: args.decision,
        reason: reason.trim(),
        reviseWithAi: args.reviseWithAi,
        sections: args.reviseWithAi ? args.sections : undefined,
        gpuHostId: args.reviseWithAi && effectiveRevGpu ? effectiveRevGpu : undefined,
        model: args.reviseWithAi && revModel ? revModel : undefined,
        sync: true,
        injectedRecommendations: args.reviseWithAi && attachedRecs.length > 0 ? attachedRecs.map((r) => r.content) : undefined,
        recommendationIds: args.reviseWithAi && attachedRecs.length > 0 ? attachedRecs.map((r) => r.id) : undefined,
      });
    },
    onSuccess: (res, vars) => {
      setReason('');
      if (vars.reviseWithAi) {
        setRevisionSections([]);
        setAttachedRecs([]);
        setRevPanelOpen(false);
        if (detail?.id) {
          setRevProgress((cur) => ({
            approvalId: detail.id,
            percent: 100,
            stage: 'done',
            message: tx(`Revisi AI selesai (${vars.sections?.length ?? 0} seksi diperbarui)!`, `AI revision complete (${vars.sections?.length ?? 0} section(s) updated)!`),
            gpu: cur?.gpu ?? (effectiveRevGpu || undefined),
            model: cur?.model ?? (revModel || defaultRevModelLabel),
          }));
          if (revClearTimerRef.current) window.clearTimeout(revClearTimerRef.current);
          revClearTimerRef.current = window.setTimeout(() => setRevProgress(null), 900);
        }
      }
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['rejections'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      const st = res.approval.status;
      const failedChannels = (res.approval.deliveryChannels ?? []).filter((ch) => ch.status === 'failed');
      if (st === 'approved' && failedChannels.length > 0) {
        const detailSummary = failedChannels
          .map((ch) => {
            const errText = (ch.lastError ?? '').trim();
            if (!errText) return ch.channel;
            const shortErr = errText.length > 110 ? `${errText.slice(0, 107)}...` : errText;
            return `${ch.channel} (${shortErr})`;
          })
          .join('; ');
        onToast(
          'error',
          tx(
            `Approval disetujui, namun delivery gagal pada: ${detailSummary} — buka tab Disetujui atau Flowchart untuk Retry`,
            `Approval approved, but delivery failed on: ${detailSummary} — open Approved tab or Flowchart to Retry`,
          ),
        );
      } else {
        const dataObj = (res?.approval?.data as Record<string, unknown> | undefined) ?? {};
        const hasGdoc = vars.reviseWithAi && Boolean(dataObj.lastGdocUrl);
        const gdocWarn = vars.reviseWithAi && typeof dataObj.lastGdocWarning === 'string' ? dataObj.lastGdocWarning.trim() : '';
        onToast(
          'success',
          st === 'pending'
            ? tx(
                `Revisi AI selesai (${vars.sections?.length ?? 0} seksi diperbarui${hasGdoc ? ' & tersinkron ke Google Doc' : ''}) — siap ditinjau ulang`,
                `AI revision complete (${vars.sections?.length ?? 0} section(s) updated${hasGdoc ? ' & synced to Google Doc' : ''}) — ready for review`,
              )
            : tx(`Approval diproses (${st})`, `Approval processed (${st})`),
        );
        if (gdocWarn) {
          onToast('info', gdocWarn);
        }
      }
    },
    onError: (err, vars) => {
      if (vars.reviseWithAi) {
        setRevProgress(null);
      }
      onToast('error', err instanceof Error ? err.message : tx('Keputusan gagal diproses', 'Failed to process decision'));
    },
  });

  const retryChMut = useMutation({
    mutationFn: ({ runId, channel, force = false }: { runId: string; channel: string; force?: boolean }) =>
      retryDeliveryChannel(runId, channel, force),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['approvals', 'detail', activeId] });
      void qc.invalidateQueries({ queryKey: ['run-detail'] });
      const ch = res?.channel;
      if (ch?.status === 'failed') {
        onToast('error', tx(`Retry ${ch.channel} gagal: ${ch.error || 'lihat Konsol Live SSE'}`, `Retry ${ch.channel} failed: ${ch.error || 'check Live SSE Console'}`));
      } else if (ch?.status === 'skipped') {
        onToast('info', tx(`Channel ${ch.channel} dilewati: ${ch.externalRef || 'konfigurasi nonaktif'}`, `Channel ${ch.channel} skipped: ${ch.externalRef || 'disabled in config'}`));
      } else {
        onToast('success', tx(`Channel ${ch?.channel || 'delivery'} berhasil (${ch?.status || 'ok'})`, `Channel ${ch?.channel || 'delivery'} succeeded (${ch?.status || 'ok'})`));
      }
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Retry channel gagal', 'Channel retry failed')),
  });

  const deadlineMut = useMutation({
    mutationFn: checkApprovalDeadlines,
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      if (r.result.expired === 0) {
        onToast('info', tx('Tidak ada case pending yang melewati batas deadline saat ini.', 'No pending cases are past their deadline.'));
      } else {
        onToast(
          'info',
          tx(
            `${r.result.expired} case melewati deadline dan dipindahkan ke tab Kedaluwarsa (IRIS case tidak dihapus otomatis).`,
            `${r.result.expired} case(s) passed deadline and moved to Expired tab (IRIS cases are not auto-deleted).`,
          ),
        );
      }
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal memeriksa deadline approval', 'Failed to check approval deadlines')),
  });

  const deleteMut = useMutation({
    mutationFn: ({ id, phrase }: { id: string; phrase: string }) => deleteApproval(id, phrase),
    onSuccess: (r) => {
      setDeleteTargetId(null);
      setEnlarged(false);
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['rejections'] });
      onToast(
        'success',
        r.irisDeleted
          ? tx('Case dihapus & DFIR-IRIS dihapus', 'Case deleted & DFIR-IRIS deleted')
          : r.irisPreserved
            ? tx('Approval dihapus (DFIR-IRIS Closed dipertahankan)', 'Approval deleted (Closed DFIR-IRIS preserved)')
            : tx('Approval & eksekusi dihentikan', 'Approval & execution stopped'),
      );
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal menghapus case', 'Failed to delete case')),
  });

  const cancelMut = useMutation({
    mutationFn: ({ id, phrase }: { id: string; phrase: string }) => cancelApproval(id, phrase),
    onSuccess: (r) => {
      setCancelTargetId(null);
      setEnlarged(false);
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['rejections'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      onToast(
        'info',
        r.alreadyCancelled
          ? tx('Approval ini sudah berstatus Dibatalkan', 'This approval is already Cancelled')
          : tx('Case dibatalkan dari approval (DFIR-IRIS dipertahankan tanpa delivery lanjutan)', 'Case cancelled from approval (DFIR-IRIS preserved without further delivery)'),
      );
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal membatalkan case', 'Failed to cancel case')),
  });

  const reopenMut = useMutation({
    mutationFn: ({ id, note }: { id: string; note: string }) => reopenApproval(id, note),
    onSuccess: (r) => {
      setReopenModalOpen(false);
      setReopenReason('');
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['rejections'] });
      void qc.invalidateQueries({ queryKey: ['run-detail'] });
      if (statusFilter !== 'all') {
        setStatusFilter('pending');
      }
      if (r.approval?.id) {
        selectApprovalItem(r.approval.id);
      }
      if (r.irisWarning) {
        onToast(
          'info',
          tx(
            `Case dibuka ulang ke Pending, namun reopen DFIR-IRIS gagal: ${r.irisWarning}`,
            `Case reopened to Pending, but DFIR-IRIS reopen failed: ${r.irisWarning}`,
          ),
        );
      } else {
        onToast(
          'success',
          r.alreadyPending
            ? tx('Case sudah berstatus Pending dan siap diedit.', 'Case is already Pending and ready to edit.')
            : tx(
                `Case dibuka ulang ke Pending${r.irisReopened ? ' (DFIR-IRIS dibuka ulang)' : ''} — silakan edit, revisi AI, atau retry node.`,
                `Case reopened to Pending${r.irisReopened ? ' (DFIR-IRIS reopened)' : ''} — edit, run AI revision, or retry nodes.`,
              ),
        );
      }
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal membuka ulang case', 'Failed to reopen case')),
  });

  const purgeMut = useMutation({
    mutationFn: (phrase: string) => purgeApprovals({ workspace, status: statusFilter, confirmPhrase: phrase }),
    onSuccess: (r) => {
      setPurgeOpen(false);
      setEnlarged(false);
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['rejections'] });
      onToast(
        'success',
        tx(
          `Purge selesai: ${r.result.deletedCount} approval, ${r.result.irisDeletedCount} IRIS dihapus (${r.result.irisPreservedCount} Closed aman)`,
          `Purge complete: ${r.result.deletedCount} approvals, ${r.result.irisDeletedCount} IRIS deleted (${r.result.irisPreservedCount} Closed preserved)`,
        ),
      );
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Purge approval gagal', 'Approval purge failed')),
  });

  const counts = listQ.data?.counts ?? { pending: 0, approved: 0, rejected: 0, expired: 0, cancelled: 0 };
  const mdText = editing ? draftMD : detail?.data?.reportMarkdown ?? (detail?.data?.markdown as string) ?? '';
  const ipChips = useMemo(
    () => resolveCaseAttackerIPs(detail?.data as Record<string, unknown> | undefined, mdText),
    [detail?.data, mdText],
  );

  const renderDetailContent = () => {
    const isMenuOpen = moreMenuOpen;
    if (detailQ.isLoading && !detail) {
      return <div className="p-8 text-center text-xs font-mono-tabular text-[var(--muted)]">{tx('Memuat detail laporan...', 'Loading report details...')}</div>;
    }
    if (!detail) return null;
    const isRejectedStatus = detail.status === 'rejected' || detail.status === 'denied';
    const isExpiredStatus = detail.status === 'expired' || detail.status === 'expired_preserved';
    const canApproveDirectly = detail.status === 'pending' || isExpiredStatus;
    const canEditOrRevise = canApproveDirectly || isRejectedStatus;
    const isOwnCase = Boolean(currentUserId && detail.createdByUserId && detail.createdByUserId === currentUserId);
    const toApprovalLabel = formatDurationCompact(detail.toApprovalMs, lang);
    const totalDurLabel = formatDurationCompact(detail.totalDurationMs, lang);
    const curClassification = String(detail.data?.classification || detail.data?.lockedClassification || 'True Positive');
    const pdfPreviewLink = reportPdfUrl('approval', detail.id, false);
    const docxDownloadLink = reportDocxUrl('approval', detail.id);

    return (
      <>
        {detailQ.isError && (
          <div className="px-4 py-2 bg-[var(--amber-bg)] border-b border-[var(--amber-line)] text-xs text-[var(--amber)]">
            {detailQ.error instanceof Error ? detailQ.error.message : 'Gagal sinkron detail terbaru — menampilkan cache daftar.'}
          </div>
        )}
        <div className="p-4 border-b border-[var(--line)] bg-[var(--surface-2)] space-y-2.5 shrink-0">
          {(() => {
            const irisHref = buildIrisCaseUrl(irisBaseUrl, detail.irisCaseId, irisApiVersion);
            const showCancelAction = detail.status !== 'approved' && detail.status !== 'cancelled';
            return (
              <>
                {/* Row 1: Case identity + IRIS link + Quick Classification */}
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-bold text-[var(--text)] font-display leading-snug">{detail.caseName}</h2>
                      <SourceEngineBadge engine={detail.sourceEngine} id={detail.jobId || detail.id} />
                    </div>
                    <div className="text-xs font-mono-tabular text-[var(--muted)] mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span>{detail.tenant || '-'}</span>
                      <span>
                        · {tx('Pembuat', 'Author')}: <strong className="text-[var(--text)]">{detail.createdByName || tx('Otomatis', 'Automated')}</strong>
                      </span>
                      {detail.decidedBy && (
                        <span>
                          · Reviewer: <strong className="text-[var(--text)]">{detail.decidedBy}</strong>
                        </span>
                      )}
                      {detail.deadlineAt && <span>· Deadline: {new Date(detail.deadlineAt).toLocaleString(locale)}</span>}
                      {toApprovalLabel && (
                        <span
                          title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(detail.submittedAt, locale)} → ${tx('Siap Approval', 'Approval Ready')}: ${formatTimestampWIB(detail.approvalReadyAt, locale)}`}
                          className="text-[var(--text-2)]"
                        >
                          · {tx('Proses → Approval', 'Submit → Approval')}: <strong className="text-[var(--text)]">{toApprovalLabel}</strong>
                        </span>
                      )}
                      {totalDurLabel && (
                        <span
                          title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(detail.submittedAt, locale)} → ${tx('Selesai Akhir', 'Completed')}: ${formatTimestampWIB(detail.completedAt, locale)}`}
                          className="text-[var(--text-2)]"
                        >
                          · {tx('Total', 'Total')}: <strong className="text-[var(--text)]">{totalDurLabel}</strong>
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {irisHref && (
                      <a
                        href={irisHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        title={`Buka DFIR-IRIS Case ${formatIrisID(detail.irisCaseId)} di tab baru`}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)] hover:opacity-90"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        IRIS {formatIrisID(detail.irisCaseId)}
                      </a>
                    )}
                    {canEditOrRevise && !editing && (
                      <select
                        value={curClassification.toLowerCase().includes('false') ? 'False Positive' : 'True Positive'}
                        disabled={quickClsMut.isPending}
                        onChange={(e) => quickClsMut.mutate({ id: detail.id, classification: e.target.value })}
                        title="Ubah cepat TP/FP & sinkron ke DFIR-IRIS"
                        aria-label="Ubah cepat klasifikasi"
                        className={`h-[32px] px-2.5 rounded-lg border text-xs font-semibold transition-colors ${
                          curClassification.toLowerCase().includes('false')
                            ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
                            : 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                        }`}
                      >
                        <option value="True Positive">True Positive</option>
                        <option value="False Positive">False Positive</option>
                      </select>
                    )}
                  </div>
                </div>

                {/* Row 2: Segmented Export & Editor Actions + More Actions Menu */}
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2.5 border-t border-[var(--line)]/60">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="inline-flex items-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] divide-x divide-[var(--line)] overflow-hidden">
                      <button
                        type="button"
                        onClick={() => setPdfPreviewOpen(true)}
                        title="Pratinjau PDF via Gotenberg"
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)] hover:opacity-90 transition-opacity"
                      >
                        <FileText className="w-3.5 h-3.5" />
                        {tx('Lihat PDF', 'Preview PDF')}
                      </button>
                      <a
                        href={docxDownloadLink}
                        download
                        title={tx('Unduh laporan format Microsoft Word (.docx)', 'Download report as Microsoft Word (.docx)')}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] transition-colors"
                      >
                        <Download className="w-3.5 h-3.5" />
                        DOCX
                      </a>
                      <button
                        type="button"
                        onClick={() => {
                          void copyToClipboard(mdText).then((ok) =>
                            onToast(ok ? 'success' : 'error', ok ? tx('Markdown laporan disalin', 'Report Markdown copied') : tx('Gagal menyalin Markdown', 'Failed to copy Markdown')),
                          );
                        }}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] transition-colors"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        {tx('Salin MD', 'Copy MD')}
                      </button>
                    </div>

                    {canEditOrRevise && (
                      <>
                        <button
                          type="button"
                          onClick={() => setEditing((v) => !v)}
                          className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)]"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                          {editing ? tx('Batal Edit', 'Cancel Edit') : tx('Edit Inline', 'Inline Edit')}
                        </button>
                        {mdText && (
                          <button
                            type="button"
                            onClick={() => setRecApplyOpen(true)}
                            title={tx('Buka Library Saran plug-and-play & rakit rekomendasi Seksi 7 untuk case ini', 'Open plug-and-play Recommendation Library & assemble Section 7 for this case')}
                            className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] hover:opacity-90 text-xs font-semibold"
                          >
                            <BookMarked className="w-3.5 h-3.5" />
                            {tx('Library Saran', 'Rec Library')}
                          </button>
                        )}
                      </>
                    )}

                    {detail.jobId && onInspectRun && (
                      <button
                        type="button"
                        onClick={() => onInspectRun(detail.jobId!)}
                        title={tx('Buka Flowchart Inspector untuk melihat log step atau Retry dari Node mana saja', 'Open Flowchart Inspector to view step logs or retry from any node')}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)]"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        {tx('Inspeksi / Retry Node', 'Inspect / Retry Node')}
                      </button>
                    )}

                    {detail.status !== 'pending' && detail.status !== 'revising' && (
                      <button
                        type="button"
                        onClick={() => setReopenModalOpen(true)}
                        title={tx('Buka ulang case agar dapat diedit, direvisi AI, retry node, lalu di-approve & kirim ulang', 'Reopen case to edit, run AI revision, retry nodes, then re-approve & resend')}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] hover:opacity-90 text-xs font-semibold"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        {tx('Buka Ulang Case', 'Reopen Case')}
                      </button>
                    )}

                    {mdText && onSendEmail && (
                      <button
                        type="button"
                        onClick={() => onSendEmail({ source: 'approval', id: detail.id })}
                        title={tx('Kirim laporan case ini via email ke alamat default atau email khusus tenant', 'Send this case report via email to default or custom tenant address')}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] hover:opacity-90 text-xs font-semibold"
                      >
                        <Mail className="w-3.5 h-3.5" />
                        {tx('Kirim Email', 'Send Email')}
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => setEnlarged((v) => !v)}
                      className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)]"
                    >
                      {enlarged ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                      {enlarged ? tx('Kecilkan', 'Shrink') : tx('Perbesar', 'Enlarge')}
                    </button>

                    {(detail.status === 'rejected' || detail.status === 'denied') && onRepeatCase && detail.workspace !== 'soc' && (
                      <button
                        type="button"
                        onClick={() =>
                          onRepeatCase({
                            workspace: detail.workspace,
                            tenant: detail.tenant,
                            ticketNumber: String(detail.data?.ticketNumber || ''),
                            irisCaseId: detail.irisCaseId,
                          })
                        }
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-xs font-semibold"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        {tx('Ulangi', 'Repeat')}
                      </button>
                    )}
                  </div>

                  <div className="relative shrink-0" ref={moreMenuRef}>
                    <button
                      type="button"
                      onClick={() => setMoreMenuOpen((v) => !v)}
                      aria-expanded={isMenuOpen}
                      aria-haspopup="menu"
                      className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)] transition-colors"
                    >
                      <MoreHorizontal className="w-3.5 h-3.5" />
                      <span>{tx('Lainnya', 'More')}</span>
                      <ChevronDown className="w-3 h-3 opacity-75" />
                    </button>

                    {isMenuOpen && (
                      <div
                        role="menu"
                        className="mecoptera-pop-in absolute right-0 top-full mt-1.5 z-50 min-w-[205px] rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl ring-1 ring-black/20 p-1 space-y-0.5"
                      >
                        {showCancelAction && (
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => {
                              setMoreMenuOpen(false);
                              setCancelTargetId(detail.id);
                            }}
                            title="Batalkan case dari antrean approval tanpa menghapus di DFIR-IRIS & tanpa delivery lanjutan (3FA)"
                            className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-left text-xs font-semibold text-[var(--amber)] hover:bg-[var(--amber-bg)] transition-colors"
                          >
                            <Ban className="w-3.5 h-3.5 shrink-0" />
                            <span>Cancel Case (3FA)</span>
                          </button>
                        )}
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setMoreMenuOpen(false);
                            setDeleteTargetId(detail.id);
                          }}
                          title="Hentikan eksekusi & hapus case dari DFIR-IRIS (3FA)"
                          className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-left text-xs font-semibold text-[var(--rose)] hover:bg-[var(--rose-bg)] transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5 shrink-0" />
                          <span>{tx('Hapus Case (3FA)', 'Delete Case (3FA)')}</span>
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </>
            );
          })()}

          {String((detail.data as Record<string, unknown> | undefined)?.aiSource || '') === 'deterministic_fallback' && (
            <div className="px-3 py-2 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-xs text-[var(--amber)] flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                <strong>Perhatian (Deterministic Fallback):</strong> Output JSON AI Tahap 2/3 gagal di-parse saat menyusun laporan ini, sehingga sistem memakai template deterministik. Gunakan <strong>Revisi AI</strong> atau periksa Inspector Pipeline sebelum menyetujui.
              </span>
            </div>
          )}

          {canEditOrRevise && isOwnCase && (
            <div className="px-3 py-2 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-xs text-[var(--amber)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{tx('Case ini dibuat oleh Anda sendiri — sebaiknya di-review dan disetujui oleh analis lain.', 'This case was created by you — it should be reviewed and approved by another analyst.')}</span>
            </div>
          )}

          {(!canApproveDirectly || isRejectedStatus) && (detail.decidedBy || detail.reason) && (
            <div
              className={`px-3 py-2 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
                isRejectedStatus
                  ? 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
                  : 'border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]'
              }`}
            >
              <span>
                {isRejectedStatus ? tx('Ditolak oleh', 'Rejected by') : tx('Keputusan oleh', 'Decision by')}{' '}
                <strong>{detail.decidedBy || '-'}</strong>
                {detail.decidedAt && ` ${tx('pada', 'on')} ${new Date(detail.decidedAt).toLocaleString(locale)} WIB`}
              </span>
              {detail.reason && (
                <span className={`font-mono-tabular ${isRejectedStatus ? 'text-[var(--text)] font-medium' : 'text-[var(--muted)]'}`}>
                  {tx('Catatan', 'Reason')}: {detail.reason}
                </span>
              )}
            </div>
          )}

          <ReportPreviewModal
            open={pdfPreviewOpen}
            onClose={() => setPdfPreviewOpen(false)}
            title={detail.caseName || `IRIS ${formatIrisID(detail.irisCaseId)}`}
            pdfUrl={pdfPreviewLink}
            docxUrl={docxDownloadLink}
          />

          {editing && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
              <select
                value={draftCls}
                onChange={(e) => setDraftCls(e.target.value)}
                className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold"
              >
                <option value="True Positive">True Positive</option>
                <option value="False Positive">False Positive</option>
              </select>
              <select
                value={draftSev}
                onChange={(e) => setDraftSev(e.target.value)}
                className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
              <button
                type="button"
                disabled={inlineMut.isPending}
                onClick={() => inlineMut.mutate()}
                className="h-[38px] inline-flex items-center justify-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold"
              >
                <Save className="w-3.5 h-3.5" />
                {inlineMut.isPending ? tx('Menyimpan...', 'Saving...') : tx('Simpan & Sinkron IRIS', 'Save & Sync IRIS')}
              </button>
            </div>
          )}
        </div>

        {ipChips.length > 0 && (
          <div
            className={`px-4 py-2 border-b border-[var(--line)] flex flex-wrap items-center gap-1.5 shrink-0 ${
              showAllIPs ? 'max-h-36 overflow-y-auto overscroll-contain' : ''
            }`}
          >
            <span className="text-xs text-[var(--muted)] mr-1">{tx('Indikator IP:', 'IP Indicators:')}</span>
            {(showAllIPs ? ipChips : ipChips.slice(0, 5)).map((chip) => {
              const metaBadge = [
                typeof chip.abuseScore === 'number' && chip.abuseScore > 0 ? `${chip.abuseScore}%` : '',
                typeof chip.hits === 'number' && chip.hits > 1 ? `${chip.hits}x` : '',
              ]
                .filter(Boolean)
                .join(' · ');
              return (
                <button
                  key={chip.ip}
                  type="button"
                  onClick={() => onInspectIP(chip.ip)}
                  title={
                    chip.isPrimary
                      ? 'IP penyerang utama pada laporan ini — klik untuk inspeksi profil aktor'
                      : 'Klik untuk inspeksi profil aktor'
                  }
                  className={`inline-flex items-center gap-1.5 font-mono-tabular text-xs px-2.5 py-0.5 rounded-full border transition-colors ${
                    chip.isPrimary
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)] font-semibold'
                      : 'bg-[var(--surface-2)] text-[var(--text-2)] border-[var(--line-strong)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <span>{chip.ip}</span>
                  {metaBadge && <span className="text-[10px] opacity-80">({metaBadge})</span>}
                </button>
              );
            })}
            {ipChips.length > 5 && (
              <button
                type="button"
                onClick={() => setShowAllIPs((v) => !v)}
                className="inline-flex items-center font-mono-tabular text-xs px-2.5 py-0.5 rounded-full border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] hover:opacity-90 font-semibold transition-opacity"
              >
                {showAllIPs ? tx('Ringkas (Top 5)', 'Collapse (Top 5)') : tx(`Tampilkan semua (+${ipChips.length - 5})`, `Show all (+${ipChips.length - 5})`)}
              </button>
            )}
          </div>
        )}

        {editing ? (
          <div className="p-4">
            <textarea
              rows={enlarged ? 26 : 16}
              value={draftMD}
              onChange={(e) => setDraftMD(e.target.value)}
              className="w-full p-3 rounded-lg border border-[var(--line-strong)] bg-[var(--bg)] font-mono-tabular text-xs"
            />
          </div>
        ) : !mdText && detailQ.isFetching ? (
          <div className="p-8 text-center text-xs font-mono-tabular text-[var(--muted)]">
            Memuat konten laporan...
          </div>
        ) : (
          <SafeMarkdown
            markdown={mdText}
            className={`p-5 overflow-y-auto overscroll-contain transition-[max-height] duration-300 ${
              enlarged ? 'max-h-[74dvh]' : 'max-h-[460px]'
            }`}
          />
        )}

        {(() => {
          const activeProg =
            revProgress && revProgress.approvalId === detail.id
              ? revProgress
              : detail.status === 'revising'
                ? {
                    approvalId: detail.id,
                    percent: 15,
                    stage: 'revising',
                    message: 'Revisi AI sedang berjalan di server...',
                    gpu: effectiveRevGpu || undefined,
                    model: revModel || defaultRevModelLabel,
                  }
                : null;
          const pct = activeProg ? Math.max(0, Math.min(100, Math.round(activeProg.percent))) : 0;
          if (!canEditOrRevise && !activeProg) return null;

          return (
            <div className="p-4 border-t border-[var(--line)] bg-[var(--surface-2)] space-y-2.5 shrink-0">
              {isExpiredStatus && (
                <div className="px-3 py-2 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-xs text-[var(--amber)]">
                  Case ini melewati batas deadline (Kedaluwarsa). IRIS case tidak dihapus otomatis — Anda masih dapat menyetujui, menolak, merevisi, atau menghapusnya manual via Hapus Case (3FA).
                </div>
              )}
              {isRejectedStatus && (
                <div className="px-3 py-2 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-xs text-[var(--amber)]">
                  {tx(
                    'Case berstatus Ditolak wajib kembali ke Pending sebelum dapat disetujui & dikirim. Setelah perbaikan (Edit Inline / Library Saran), klik Ajukan ke Pending atau jalankan Revisi AI.',
                    'Rejected cases must return to Pending before they can be approved & sent. After edits (Inline Edit / Rec Library), click Submit to Pending or run AI Revise.',
                  )}
                </div>
              )}
              {canEditOrRevise && (
                <input
                  type="text"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder={
                    isRejectedStatus
                      ? tx('Catatan perbaikan untuk diajukan ke Pending, atau pembaruan alasan penolakan...', 'Revision note when submitting back to Pending, or updated rejection reason...')
                      : tx('Catatan penolakan atau ringkasan alasan (opsional saat menyetujui)...', 'Rejection note or reason summary (optional when approving)...')
                  }
                  className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs"
                />
              )}

              {activeProg && (
                <div className="rounded-lg border border-[var(--amber-line)] bg-[var(--surface)] px-3 py-2.5 space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="w-2 h-2 rounded-full bg-[var(--amber)] animate-pulse shrink-0" />
                      <span className="font-medium text-[var(--text)] truncate">{activeProg.message}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0 font-mono-tabular">
                      {activeProg.model && (
                        <span className="hidden sm:inline text-[10px] px-1.5 py-0.5 rounded bg-[var(--surface-2)] text-[var(--text-2)] border border-[var(--line)]">
                          {activeProg.model}
                        </span>
                      )}
                      <span className={`text-xs font-bold ${pct >= 100 ? 'text-[var(--green)]' : 'text-[var(--amber)]'}`}>
                        {pct}%
                      </span>
                    </div>
                  </div>
                  <div
                    role="progressbar"
                    aria-label="Progress Revisi AI"
                    aria-valuenow={pct}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    className="h-2 w-full rounded-full bg-[var(--surface-2)] overflow-hidden border border-[var(--line)]"
                  >
                    <div
                      style={{ width: `${pct}%` }}
                      className={`h-full rounded-full transition-[width] duration-300 ease-out ${
                        pct >= 100 ? 'bg-[var(--green)]' : 'bg-[var(--amber)]'
                      }`}
                    />
                  </div>
                </div>
              )}

              {canEditOrRevise && (
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <button
                    type="button"
                    disabled={decideMut.isPending || reopenMut.isPending}
                    onClick={() => decideMut.mutate({ decision: 'reject', reviseWithAi: false })}
                    className="h-[38px] inline-flex items-center gap-1.5 px-3.5 rounded-lg border border-[var(--rose-line)] bg-[var(--surface)] text-[var(--rose)] hover:bg-[var(--rose-bg)] text-xs font-semibold disabled:opacity-50"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    {isRejectedStatus ? tx('Perbarui Tolak', 'Update Rejection') : tx('Tolak', 'Reject')}
                  </button>
                  <button
                    type="button"
                    disabled={decideMut.isPending || reopenMut.isPending || detail.sourceEngine === 'diptera'}
                    title={
                      detail.sourceEngine === 'diptera'
                        ? tx('Revisi AI hanya untuk case Mecoptera', 'AI Revision is only available for Mecoptera cases')
                        : tx('Buka pop-up Revisi Laporan dengan AI', 'Open AI Report Revision dialog')
                    }
                    onClick={() => setRevPanelOpen(true)}
                    className="h-[38px] inline-flex items-center gap-1.5 px-3.5 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] hover:opacity-90 text-xs font-semibold transition-all disabled:opacity-45 disabled:cursor-not-allowed"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    {decideMut.isPending && decideMut.variables?.reviseWithAi
                      ? tx(`Merevisi (${pct}%)...`, `Revising (${pct}%)...`)
                      : revisionSections.length > 0
                        ? tx(`Revisi AI (${revisionSections.length} seksi)`, `AI Revise (${revisionSections.length} sections)`)
                        : tx('Revisi AI', 'AI Revise')}
                  </button>
                  {isRejectedStatus ? (
                    <button
                      type="button"
                      disabled={decideMut.isPending || reopenMut.isPending}
                      onClick={() => reopenMut.mutate({ id: detail.id, note: reason.trim() })}
                      title={tx('Pindahkan case ke Pending agar dapat ditinjau & disetujui ulang (tidak langsung mengirim)', 'Move case back to Pending for re-review & approval (does not send directly)')}
                      className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
                    >
                      <RotateCcw className={`w-3.5 h-3.5 ${reopenMut.isPending ? 'animate-spin' : ''}`} />
                      {reopenMut.isPending ? tx('Memindahkan...', 'Moving...') : tx('Ajukan ke Pending', 'Submit to Pending')}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={decideMut.isPending}
                      onClick={() => decideMut.mutate({ decision: 'approve' })}
                      className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--green)] text-white text-xs font-semibold hover:opacity-90 disabled:opacity-50"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      {decideMut.isPending && !decideMut.variables?.reviseWithAi ? tx('Memproses...', 'Processing...') : tx('Setujui & Kirim', 'Approve & Send')}
                    </button>
                  )}
                </div>
              )}
            </div>
          );
        })()}

        {(detail.deliveryChannels?.length ?? 0) > 0 && (
          <div className="p-4 border-t border-[var(--line)] bg-[var(--surface-2)] space-y-2">
            <div className="text-xs font-bold text-[var(--text-2)]">Delivery Channels</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {detail.deliveryChannels!.map((ch) => (
                <div
                  key={ch.id}
                  className="rounded-lg border border-[var(--line)] bg-[var(--surface)] p-2.5 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tabular font-semibold">{ch.channel}</span>
                      <StatusPill status={ch.status} />
                    </div>
                    <div className="text-xs font-mono-tabular text-[var(--muted)] truncate mt-0.5">
                      {ch.lastError || ch.externalRef || ch.idempotencyKey}
                    </div>
                  </div>
                  {detail.jobId && (
                    <button
                      type="button"
                      disabled={retryChMut.isPending}
                      onClick={() => retryChMut.mutate({ runId: detail.jobId!, channel: ch.channel, force: true })}
                      title={
                        ch.status === 'sent' && ch.channel === 'email_smtp'
                          ? 'Kirim ulang paksa email SMTP (bypass proteksi anti-double-send)'
                          : 'Jalankan ulang channel delivery ini'
                      }
                      className={`inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs font-semibold shrink-0 disabled:opacity-50 ${
                        ch.status === 'failed'
                          ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)]'
                          : 'border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]'
                      }`}
                    >
                      <RefreshCw className={`w-3 h-3 ${retryChMut.isPending ? 'animate-spin' : ''}`} />
                      {ch.status === 'failed' || ch.status === 'pending' ? 'Retry' : 'Ulangi'}
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </>
    );
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">Approval</h1>

        <div className="flex flex-wrap items-center gap-2">
          <search className="relative">
            <Search className="w-3.5 h-3.5 text-[var(--muted)] absolute left-3 top-2.5" />
            <input
              type="search"
              value={searchQ}
              onChange={(e) => setSearchQ(e.target.value)}
              placeholder={tx('Cari case, IRIS, tenant, pembuat...', 'Search case, IRIS, tenant, author...')}
              aria-label={tx('Cari case atau IRIS', 'Search case or IRIS')}
              className="h-[36px] pl-8 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs w-56"
            />
          </search>

          <button
            type="button"
            onClick={() => setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'))}
            title="Klik untuk membalik arah urutan ASC <-> DESC"
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-medium"
          >
            {sortDir === 'desc' ? <ArrowDownWideNarrow className="w-3.5 h-3.5" /> : <ArrowUpNarrowWide className="w-3.5 h-3.5" />}
            <span>{quickSortLabel}</span>
          </button>

          <div ref={filterPopRef} className="relative">
            <button
              type="button"
              onClick={() => setFilterOpen((v) => !v)}
              aria-expanded={filterOpen}
              className={`h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border text-xs font-semibold transition-colors ${
                filterOpen || activeFilterCount > 0
                  ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                  : 'border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text)]'
              }`}
            >
              <Filter className="w-3.5 h-3.5" />
              <span>{tx('Filter & Urutkan', 'Filter & Sort')}</span>
              {activeFilterCount > 0 && (
                <span className="px-1.5 py-0.2 rounded-full bg-[var(--primary-bg)] text-[var(--primary-ink)] font-mono-tabular text-xs">
                  {activeFilterCount}
                </span>
              )}
            </button>

            {filterOpen && (
              <div className="mecoptera-pop-in absolute right-0 mt-2 z-50 w-[min(94vw,430px)] rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl p-4 space-y-3.5 text-xs">
                <div className="flex items-center justify-between border-b border-[var(--line)] pb-2">
                  <span className="font-bold text-[var(--text)]">{tx('Filter & Pengurutan Approval', 'Filter & Sort Approvals')}</span>
                  <button
                    type="button"
                    onClick={() => setFilterOpen(false)}
                    aria-label="Tutup popover filter"
                    className="p-1 rounded hover:bg-[var(--surface-hover)] text-[var(--muted)]"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="space-y-1.5">
                  <div className="font-semibold text-[var(--text-2)]">{tx('Urutkan Berdasarkan', 'Sort By')}</div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        ['time', tx('Waktu', 'Time')],
                        ['case', 'IRIS ID'],
                        ['severity', 'Severity'],
                      ] as const
                    ).map(([k, lbl]) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setSortBy(k)}
                        className={`px-2.5 py-1.5 rounded-lg border font-medium ${
                          sortBy === k
                            ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                            : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)]'
                        }`}
                      >
                        {lbl}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'))}
                      className="ml-auto px-2.5 py-1.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular font-semibold"
                    >
                      {sortDir === 'desc' ? 'DESC' : 'ASC'}
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  {tenants.length > 0 && (
                    <label className="space-y-1">
                      <span className="block font-semibold text-[var(--text-2)]">Tenant</span>
                      <select
                        value={tenantFilter}
                        onChange={(e) => setTenantFilter(e.target.value)}
                        className="w-full h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                      >
                        <option value="all">{tx('Semua Tenant', 'All Tenants')}</option>
                        {tenants.map((t) => (
                          <option key={t.key} value={t.key}>
                            {t.label}
                          </option>
                        ))}
                      </select>
                    </label>
                  )}

                  <label className="space-y-1">
                    <span className="block font-semibold text-[var(--text-2)]">Severity</span>
                    <select
                      value={severityFilter}
                      onChange={(e) => setSeverityFilter(e.target.value)}
                      className="w-full h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                    >
                      <option value="all">{tx('Semua Severity', 'All Severities')}</option>
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                      <option value="Low">Low</option>
                    </select>
                  </label>

                  <label className="space-y-1">
                    <span className="block font-semibold text-[var(--text-2)]">{tx('Klasifikasi', 'Classification')}</span>
                    <select
                      value={classificationFilter}
                      onChange={(e) => setClassificationFilter(e.target.value)}
                      className="w-full h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                    >
                      <option value="all">{tx('Semua Klasifikasi', 'All Classifications')}</option>
                      <option value="True Positive">True Positive</option>
                      <option value="False Positive">False Positive</option>
                    </select>
                  </label>

                  <label className="space-y-1">
                    <span className="block font-semibold text-[var(--text-2)]">{tx('Pembuat', 'Author')}</span>
                    <select
                      value={creatorFilter}
                      onChange={(e) => {
                        creatorTouchedRef.current = true;
                        setCreatorFilter(e.target.value);
                      }}
                      className="w-full h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                    >
                      <option value="all">{tx('Semua Pembuat', 'All Authors')}</option>
                      {currentUserId && <option value="others">{tx('Selain Saya (Analis Lain)', 'Others (Other Analysts)')}</option>}
                      {currentUserId && <option value="me">{tx('Case Saya', 'My Cases')}</option>}
                      {(usersQ.data?.users ?? []).map((u) => (
                        <option key={u.id} value={u.displayName || u.username}>
                          {u.displayName || u.username}
                        </option>
                      ))}
                      <option value="unknown">n8n / Otomatis</option>
                    </select>
                  </label>
                </div>

                <div className="space-y-1">
                  <span className="block font-semibold text-[var(--text-2)]">{tx('Rentang Waktu (WIB)', 'Time Range (WIB)')}</span>
                  <DateTimeRangePicker from={range.from} to={range.to} onChange={setRange} />
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-[var(--line)]">
                  <button
                    type="button"
                    onClick={resetAllFilters}
                    className="px-3 py-1.5 rounded-lg border border-[var(--line)] hover:bg-[var(--surface-hover)] text-[var(--muted)] font-medium"
                  >
                    Reset Filter
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterOpen(false)}
                    className="px-3.5 py-1.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                  >
                    {tx('Terapkan', 'Apply')}
                  </button>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => void listQ.refetch()}
            title="Segarkan daftar approval"
            aria-label="Segarkan"
            className="h-[36px] w-[36px] inline-flex items-center justify-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${listQ.isFetching ? 'animate-spin' : ''}`} />
          </button>

          <button
            type="button"
            disabled={deadlineMut.isPending}
            title="Periksa case pending yang melewati batas deadline WIB dan pindahkan ke tab Kedaluwarsa tanpa menghapus case di DFIR-IRIS."
            onClick={() => deadlineMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-medium disabled:opacity-60"
          >
            <Clock className={`w-3.5 h-3.5 ${deadlineMut.isPending ? 'animate-spin' : ''}`} />
            {deadlineMut.isPending ? tx('Mengecek...', 'Checking...') : tx('Cek Deadline', 'Check Deadlines')}
          </button>

          <button
            type="button"
            onClick={() => setPurgeOpen(true)}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-xs font-semibold"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {tx('Purge Semua', 'Purge All')}
          </button>
        </div>
      </div>

      {/* Status Filter Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              ['pending', `Pending (${counts.pending})`],
              ['approved', tx(`Disetujui (${counts.approved})`, `Approved (${counts.approved})`)],
              ['rejected', tx(`Ditolak (${counts.rejected})`, `Rejected (${counts.rejected})`)],
              ['expired', tx(`Kedaluwarsa (${counts.expired})`, `Expired (${counts.expired})`)],
              ['cancelled', tx(`Dibatalkan (${counts.cancelled ?? 0})`, `Cancelled (${counts.cancelled ?? 0})`)],
              ['all', tx('Semua', 'All')],
            ] as const
          ).map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              onClick={() => {
                setStatusFilter(k);
                setSelectedId(null);
                setPage(1);
                creatorTouchedRef.current = false;
                setCreatorFilter(defaultCreatorForStatus(k, currentUserId));
                onNavigateState?.({ approvalStatus: k, page: undefined });
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                statusFilter === k
                  ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                  : 'bg-[var(--surface)] text-[var(--text-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {/* Active Filter Summary Pills */}
      {activeFilterCount > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          {tenantFilter !== 'all' && (
            <button
              type="button"
              onClick={() => setTenantFilter('all')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-medium"
            >
              <span>Tenant: {tenantFilter}</span>
              <X className="w-3 h-3" />
            </button>
          )}
          {severityFilter !== 'all' && (
            <button
              type="button"
              onClick={() => setSeverityFilter('all')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-medium"
            >
              <span>Severity: {severityFilter}</span>
              <X className="w-3 h-3" />
            </button>
          )}
          {classificationFilter !== 'all' && (
            <button
              type="button"
              onClick={() => setClassificationFilter('all')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-medium"
            >
              <span>{classificationFilter}</span>
              <X className="w-3 h-3" />
            </button>
          )}
          {creatorFilter !== 'all' && (
            <button
              type="button"
              onClick={() => {
                creatorTouchedRef.current = true;
                setCreatorFilter('all');
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-medium"
            >
              <span>
                Pembuat:{' '}
                {creatorFilter === 'others'
                  ? 'Selain Saya'
                  : creatorFilter === 'me'
                    ? 'Case Saya'
                    : creatorFilter === 'unknown'
                      ? 'Otomatis'
                      : creatorFilter}
              </span>
              <X className="w-3 h-3" />
            </button>
          )}
          {(range.from || range.to) && (
            <button
              type="button"
              onClick={() => setRange({ from: '', to: '' })}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-medium"
            >
              <span>Waktu: {range.from || '...'} s/d {range.to || '...'}</span>
              <X className="w-3 h-3" />
            </button>
          )}
          <button
            type="button"
            onClick={resetAllFilters}
            className="px-2 py-1 text-[var(--muted)] hover:text-[var(--text)] underline"
          >
            Reset semua
          </button>
        </div>
      )}

      <SectionCard noPadding>
        {items.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<CheckCircle2 className="w-5 h-5" />}
              title={tx('Antrean approval kosong', 'Approval queue is empty')}
              description={
                creatorFilter === 'others'
                  ? tx(
                      'Tidak ada case dari analis lain pada filter ini. Ubah filter Pembuat ke Semua Pembuat atau Case Saya untuk melihat case buatan Anda sendiri.',
                      'No cases from other analysts match this filter. Change Author filter to All Authors or My Cases to view your own cases.',
                    )
                  : tx('Tidak ada case pada filter status ini.', 'No cases match this status filter.')
              }
            />
          </div>
        ) : (
          <div className="flex flex-col lg:flex-row items-stretch overflow-hidden">
            {/* Master List (stretches to match right Detail Pane height & collapses smoothly to the left on Perbesar) */}
            <div
              aria-hidden={enlarged}
              className={`shrink-0 lg:relative bg-[var(--surface-2)] flex flex-col justify-between overflow-hidden transition-[width,max-height,opacity] duration-500 ease-[cubic-bezier(0.22,1,0.36,1)] ${
                enlarged
                  ? 'max-h-0 opacity-0 pointer-events-none border-b-0 lg:w-0 lg:max-h-none lg:border-r-0'
                  : 'w-full max-h-[420px] opacity-100 border-b border-[var(--line)] lg:w-[34%] lg:max-h-none lg:border-b-0 lg:border-r'
              }`}
            >
              <div className="w-full lg:absolute lg:inset-y-0 lg:left-0 lg:min-w-[280px] flex flex-col justify-between h-full">
                <div className="divide-y divide-[var(--line)] overflow-y-auto flex-1 min-h-0">
                  {items.map((a) => {
                    const active = activeId === a.id;
                    const rowIrisHref = buildIrisCaseUrl(irisBaseUrl, a.irisCaseId, irisApiVersion);
                    return (
                      <button
                        key={a.id}
                        type="button"
                        onMouseEnter={() =>
                          void qc.prefetchQuery({
                            queryKey: ['approvals', 'detail', a.id],
                            queryFn: () => getApproval(a.id),
                            staleTime: a.status === 'pending' || a.status === 'revising' ? 15_000 : 5 * 60_000,
                          })
                        }
                        onClick={() => selectApprovalItem(a.id)}
                        className={`w-full text-left p-3.5 space-y-1.5 transition-colors ${
                          active ? 'bg-[var(--ws-accent-soft)]' : 'bg-[var(--surface)] hover:bg-[var(--surface-hover)]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          {rowIrisHref ? (
                            <a
                              href={rowIrisHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              onClick={(e) => e.stopPropagation()}
                              title={`Buka DFIR-IRIS Case ${formatIrisID(a.irisCaseId)}`}
                              className="inline-flex items-center gap-1 font-mono-tabular text-xs font-bold text-[var(--ws-accent-text)] hover:underline"
                            >
                              IRIS {formatIrisID(a.irisCaseId)}
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          ) : (
                            <span className="font-mono-tabular text-xs font-bold text-[var(--ws-accent-text)]">
                              IRIS {formatIrisID(a.irisCaseId)}
                            </span>
                          )}
                          <div className="flex items-center gap-1">
                            <SeverityBadge severity={a.severity} />
                            <StatusPill status={a.status} />
                          </div>
                        </div>
                        <div className="text-xs font-semibold text-[var(--text)] line-clamp-2">{a.caseName}</div>
                        <div className="flex flex-wrap items-center justify-between gap-1 text-xs font-mono-tabular text-[var(--muted)]">
                          <span className="truncate">
                            {a.tenant || '-'} · {tx('Oleh', 'By')} {a.createdByName || tx('Otomatis', 'Automated')}
                            {a.decidedBy ? ` · Rev ${a.decidedBy}` : ''}
                          </span>
                          <span className="shrink-0">
                            {a.deadlineAt ? `${new Date(a.deadlineAt).toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' })} WIB` : '-'}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <SourceEngineBadge engine={a.sourceEngine} id={a.jobId || a.id} compact />
                          {(a.toApprovalMs !== undefined || a.totalDurationMs !== undefined) && (
                            <span className="text-[11px] font-mono-tabular text-[var(--muted)] flex items-center gap-1.5">
                              {a.toApprovalMs !== undefined && (
                                <span title={tx('Waktu submit sampai siap approval', 'Time from submit to approval ready')}>
                                  {tx('Proses', 'Proc')} {formatDurationCompact(a.toApprovalMs, lang)}
                                </span>
                              )}
                              {a.totalDurationMs !== undefined && (
                                <span title={tx('Waktu total submit sampai selesai akhir', 'Total time from submit to completion')}>
                                  · {tx('Total', 'Total')} {formatDurationCompact(a.totalDurationMs, lang)}
                                </span>
                              )}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
                {total > 0 && (
                  <PaginationBar
                    compact
                    total={total}
                    page={page}
                    pageSize={pageSize}
                    onPageChange={(next) => {
                      setPage(next);
                      onNavigateState?.({ approvalStatus: statusFilter, page: next > 1 ? next : undefined });
                    }}
                    onPageSizeChange={(n) => setPageSize(n)}
                  />
                )}
              </div>
            </div>

            {/* Detail Pane */}
            <div className="flex-1 min-w-0 lg:min-h-[560px] bg-[var(--surface)] flex flex-col min-h-0 transition-colors duration-200">
              {renderDetailContent()}
            </div>
          </div>
        )}
      </SectionCard>

      {/* Single Case Cancel 3FA Modal (No IRIS deletion, No Delivery) */}
      <PurgeConfirmModal
        open={Boolean(cancelTargetId)}
        onClose={() => setCancelTargetId(null)}
        tone="amber"
        title={tx('Batalkan Case Approval (Cancel Case 3FA)', 'Cancel Approval Case (3FA)')}
        targetSummary={detail ? `${detail.caseName} (IRIS ${formatIrisID(detail.irisCaseId)})` : tx('Case terpilih', 'Selected case')}
        confirmPhrase="CANCEL CASE"
        confirmButtonLabel={tx('Batalkan Case', 'Cancel Case')}
        step2Warning={tx(
          'Case DFIR-IRIS TIDAK akan dihapus maupun ditutup. Tidak ada Email, GDoc, Sheet MTTD, atau Telegram yang dikirim. Approval & run hanya ditandai Dibatalkan.',
          'The DFIR-IRIS case will NOT be deleted or closed. No Email, GDoc, MTTD Sheet, or Telegram will be sent. The approval & run are only marked Cancelled.',
        )}
        ackLabel={tx(
          'Saya memahami case dibatalkan dari approval tanpa mengubah atau menghapus DFIR-IRIS.',
          'I understand the case is cancelled from approval without modifying or deleting DFIR-IRIS.',
        )}
        busy={cancelMut.isPending}
        consequences={[
          tx('Menghentikan pipeline worker jika proses masih berjalan dan menandai status Dibatalkan.', 'Stops the pipeline worker if still running and marks status Cancelled.'),
          tx('Case di DFIR-IRIS tetap utuh apa adanya (tidak dihapus dan tidak di-close).', 'The DFIR-IRIS case remains intact (not deleted or closed).'),
          tx('Tidak menjalankan pengiriman Email SMTP, Google Docs, Google Sheets MTTD, maupun Telegram.', 'Skips Email SMTP, Google Docs, Google Sheets MTTD, and Telegram delivery.'),
        ]}
        onConfirm={(phrase) => {
          if (cancelTargetId) cancelMut.mutate({ id: cancelTargetId, phrase });
        }}
      />

      {/* Single Case Delete 3FA Modal */}
      <PurgeConfirmModal
        open={Boolean(deleteTargetId)}
        onClose={() => setDeleteTargetId(null)}
        title={tx('Hapus Case Approval (3FA)', 'Delete Approval Case (3FA)')}
        targetSummary={detail ? `${detail.caseName} (IRIS #${detail.irisCaseId || '-'})` : tx('Case terpilih', 'Selected case')}
        confirmPhrase="HAPUS CASE"
        busy={deleteMut.isPending}
        consequences={[
          tx('Menghentikan eksekusi pipeline worker jika job masih berjalan.', 'Stops pipeline worker execution if the job is still running.'),
          tx('Menghapus case DFIR-IRIS apabila masih berstatus Open (case Closed tetap dipertahankan).', 'Deletes the DFIR-IRIS case if still Open (Closed cases are preserved).'),
          tx('Menghapus entri approval dan rejection notice terkait secara permanen.', 'Permanently deletes the approval entry and related rejection notices.'),
        ]}
        onConfirm={(phrase) => {
          if (deleteTargetId) deleteMut.mutate({ id: deleteTargetId, phrase });
        }}
      />

      {/* Purge All Approvals 3FA Modal */}
      <PurgeConfirmModal
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        title={tx('Purge Approval & DFIR-IRIS (3FA)', 'Purge Approvals & DFIR-IRIS (3FA)')}
        targetSummary={tx(
          `Filter aktif: Workspace ${workspace.toUpperCase()} · Status ${statusFilter.toUpperCase()}`,
          `Active filter: Workspace ${workspace.toUpperCase()} · Status ${statusFilter.toUpperCase()}`,
        )}
        confirmPhrase="PURGE APPROVAL"
        busy={purgeMut.isPending}
        consequences={[
          tx('Menghentikan seluruh proses pipeline aktif untuk approval pada filter ini.', 'Stops all active pipeline runs for approvals matching this filter.'),
          tx('Menghapus seluruh case DFIR-IRIS terkait yang masih berstatus Open (case Closed dilindungi).', 'Deletes all associated Open DFIR-IRIS cases (Closed cases are protected).'),
          tx('Mengosongkan antrean approval & rejection notice yang cocok dengan filter.', 'Clears approval entries & rejection notices matching this filter.'),
        ]}
        onConfirm={(phrase) => purgeMut.mutate(phrase)}
      />

      {/* Reopen Case Confirmation Modal */}
      <NativeDialog
        open={reopenModalOpen && Boolean(detail)}
        onClose={() => {
          if (!reopenMut.isPending) setReopenModalOpen(false);
        }}
        preventClose={reopenMut.isPending}
        closedBy={reopenMut.isPending ? 'none' : 'closerequest'}
        panelClassName="w-full max-w-lg rounded-2xl border border-[var(--amber-line)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-[var(--line)] bg-[var(--amber-bg)] flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <RotateCcw className="w-5 h-5 text-[var(--amber)] shrink-0 mt-0.5" />
            <div>
              <h1 className="text-base font-bold text-[var(--amber)] font-display">{tx('Buka Ulang Case Approval', 'Reopen Approval Case')}</h1>
              <p className="text-xs text-[var(--text-2)] mt-0.5">
                {detail ? `${detail.caseName} (IRIS ${formatIrisID(detail.irisCaseId)})` : ''}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={reopenMut.isPending}
            onClick={() => setReopenModalOpen(false)}
            aria-label="Tutup dialog"
            className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-3 text-xs text-[var(--text-2)]">
          <ul className="space-y-1.5 list-disc pl-5">
            <li>
              Status approval kembali ke <strong className="text-[var(--text)]">Pending</strong> (dapat dilakukan Edit Inline, Revisi AI, dan Inspeksi / Retry Node).
            </li>
            <li>Case DFIR-IRIS akan dicoba dibuka ulang apabila sebelumnya berstatus Closed.</li>
            <li>Status delivery akan di-reset agar laporan hasil perubahan dapat dikirim ulang saat di-Approve kembali.</li>
          </ul>
          <div className="space-y-1.5 pt-1">
            <label className="block text-xs font-medium text-[var(--text)]">{tx('Catatan pembukaan ulang (opsional)', 'Reopen note (optional)')}</label>
            <input
              type="text"
              value={reopenReason}
              onChange={(e) => setReopenReason(e.target.value)}
              placeholder={tx('Mis. Perlu perbaikan tabel kronologi / retry parse_alert sebelum kirim ulang...', 'e.g. Fix timeline table / retry parse_alert before resending...')}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>
        </div>

        <div className="px-5 py-3.5 border-t border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={reopenMut.isPending}
            onClick={() => setReopenModalOpen(false)}
            className="h-[36px] px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] disabled:opacity-50"
          >
            {tx('Batal', 'Cancel')}
          </button>
          <button
            type="button"
            disabled={reopenMut.isPending || !detail}
            onClick={() => {
              if (detail) reopenMut.mutate({ id: detail.id, note: reopenReason });
            }}
            className="h-[36px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold disabled:opacity-50"
          >
            {reopenMut.isPending ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <RotateCcw className="w-3.5 h-3.5" />}
            {reopenMut.isPending ? tx('Membuka Ulang...', 'Reopening...') : tx('Konfirmasi Buka Ulang', 'Confirm Reopen')}
          </button>
        </div>
      </NativeDialog>

      {/* AI Revision Pop-up Modal */}
      {(() => {
        const revBusy = decideMut.isPending && Boolean(decideMut.variables?.reviseWithAi);
        const modalProg =
          revProgress && detail && revProgress.approvalId === detail.id
            ? revProgress
            : detail?.status === 'revising'
              ? {
                  approvalId: detail.id,
                  percent: 15,
                  stage: 'revising',
                  message: 'Revisi AI sedang berjalan di server...',
                  gpu: effectiveRevGpu || undefined,
                  model: revModel || defaultRevModelLabel,
                }
              : null;
        const modalPct = modalProg ? Math.max(0, Math.min(100, Math.round(modalProg.percent))) : 0;
        const modalVramSet = new Set(gpuModelsQ.data?.loadedVram ?? []);
        const modalModels = gpuModelsQ.data?.models ?? [];

        return (
          <NativeDialog
            open={revPanelOpen && Boolean(detail)}
            onClose={() => {
              if (!revBusy) setRevPanelOpen(false);
            }}
            preventClose={revBusy}
            closedBy={revBusy ? 'none' : 'any'}
            panelClassName="w-full max-w-2xl rounded-2xl border border-[var(--amber-line)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden"
          >
            <div className="px-5 py-4 border-b border-[var(--line)] bg-[var(--amber-bg)] flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0">
                <Sparkles className="w-5 h-5 text-[var(--amber)] shrink-0 mt-0.5" />
                <div className="min-w-0">
                  <h1 className="text-base font-bold text-[var(--amber)] font-display">{tx('Revisi Laporan dengan AI', 'Revise Report with AI')}</h1>
                  <p className="text-xs text-[var(--text-2)] mt-0.5 truncate">
                    {detail ? `${detail.caseName} (IRIS ${formatIrisID(detail.irisCaseId)})` : ''}
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={revBusy}
                onClick={() => setRevPanelOpen(false)}
                aria-label="Tutup dialog Revisi AI"
                className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] disabled:opacity-50"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-3.5 text-xs max-h-[72dvh] overflow-y-auto overscroll-contain">
              <div className="space-y-1.5">
                <label htmlFor="rev-instruction-input" className="block text-[11px] font-semibold uppercase tracking-wide text-[var(--muted)]">
                  {tx('Instruksi Revisi AI', 'AI Revision Instructions')}
                </label>
                <textarea
                  id="rev-instruction-input"
                  rows={3}
                  value={reason}
                  disabled={revBusy}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder={tx('Jelaskan perubahan yang diinginkan AI pada seksi terpilih...', 'Describe the changes you want AI to make on the selected sections...')}
                  className="w-full p-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)] resize-y"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label
                    htmlFor="rev-gpu-select"
                    className="block text-[10px] font-semibold uppercase tracking-wide text-[var(--muted)] mb-1"
                  >
                    GPU Revisi AI
                  </label>
                  <select
                    id="rev-gpu-select"
                    value={effectiveRevGpu}
                    disabled={decideMut.isPending}
                    onChange={(e) => {
                      setRevGpuId(e.target.value);
                      setRevModel('');
                    }}
                    className="w-full h-9 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                  >
                    {(gpusQ.data?.items ?? []).length === 0 ? (
                      <option value={effectiveRevGpu || 'a30'}>{effectiveRevGpu ? effectiveRevGpu.toUpperCase() : 'GPU A30'}</option>
                    ) : (
                      (gpusQ.data?.items ?? []).map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name} ({g.id.toUpperCase()})
                        </option>
                      ))
                    )}
                  </select>
                </div>
                <div>
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <label
                      htmlFor="rev-model-select"
                      className="block text-[10px] font-semibold uppercase tracking-wide text-[var(--muted)]"
                    >
                      Model AI Revisi
                    </label>
                    {gpuModelsQ.isFetching ? (
                      <span className="text-[10px] font-mono-tabular text-[var(--muted)]">memuat...</span>
                    ) : gpuModelsQ.data && !gpuModelsQ.data.reachable ? (
                      <span className="text-[10px] font-mono-tabular text-[var(--rose)]">GPU offline</span>
                    ) : null}
                  </div>
                  <select
                    id="rev-model-select"
                    value={revModel}
                    disabled={decideMut.isPending}
                    onChange={(e) => setRevModel(e.target.value)}
                    className="w-full h-9 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                  >
                    <option value="">Otomatis ({defaultRevModelLabel})</option>
                    {modalModels.map((m) => (
                      <option key={m} value={m}>
                        {modalVramSet.has(m) ? `⚡ ${m} (VRAM)` : m}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-2 pt-2 border-t border-[var(--line)]">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="font-semibold text-[var(--text-2)] inline-flex items-center gap-1.5">
                    <BookMarked className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" />
                    Sisipkan Saran dari Library (Opsional)
                  </span>
                  <button
                    type="button"
                    disabled={revBusy}
                    onClick={() => setRecAiPickerOpen(true)}
                    className="text-[var(--ws-accent-text)] hover:underline font-semibold disabled:opacity-50"
                  >
                    Buka Library...
                  </button>
                </div>

                {(revSuggestQ.data?.suggested?.length ?? 0) > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[10px] text-[var(--muted)] mr-0.5">Rekomendasi cocok:</span>
                    {revSuggestQ.data!.suggested.slice(0, 3).map((rec) => {
                      const active = attachedRecs.some((a) => a.id === rec.id);
                      return (
                        <button
                          key={rec.id}
                          type="button"
                          disabled={revBusy}
                          onClick={() => toggleAttachedRec(rec)}
                          title={rec.content}
                          className={`px-2 py-1 rounded-md text-[11px] font-medium border transition-colors ${
                            active
                              ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] font-semibold'
                              : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)] hover:border-[var(--line-strong)]'
                          }`}
                        >
                          {active ? '✓ ' : '+ '}
                          {rec.title}
                        </button>
                      );
                    })}
                  </div>
                )}

                {attachedRecs.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {attachedRecs.map((rec) => (
                      <span
                        key={`att-${rec.id}`}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-medium"
                      >
                        <span>{rec.title}</span>
                        <button
                          type="button"
                          disabled={revBusy}
                          onClick={() => toggleAttachedRec(rec)}
                          aria-label={`Hapus ${rec.title}`}
                          className="hover:opacity-75"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2 pt-2 border-t border-[var(--line)]">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="font-semibold text-[var(--text-2)]">
                    Target Seksi Revisi AI{' '}
                    <span className="font-normal text-[var(--muted)]">
                      ({revisionSections.length > 0 ? `${revisionSections.length} dipilih — seksi lain tidak diubah` : 'wajib pilih minimal 1 seksi'})
                    </span>
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={revBusy}
                      onClick={() => setRevisionSections([...NARRATIVE_SECTION_IDS])}
                      className="text-[var(--blue)] hover:underline font-medium disabled:opacity-50"
                    >
                      Pilih Narasi (1, 5–8)
                    </button>
                    {revisionSections.length > 0 && (
                      <button
                        type="button"
                        disabled={revBusy}
                        onClick={() => setRevisionSections([])}
                        className="text-[var(--muted)] hover:text-[var(--text)] disabled:opacity-50"
                      >
                        Kosongkan
                      </button>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {REVISION_SECTIONS.map((sec) => {
                    const checked = revisionSections.includes(sec.id);
                    return (
                      <button
                        key={sec.id}
                        type="button"
                        aria-pressed={checked}
                        disabled={decideMut.isPending}
                        onClick={() => toggleRevisionSection(sec.id)}
                        className={`px-2.5 py-1.5 rounded-md text-[11px] font-medium border transition-colors ${
                          checked
                            ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] font-semibold'
                            : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)] hover:border-[var(--line-strong)]'
                        }`}
                      >
                        {checked ? '✓ ' : ''}
                        {tx(sec.labelId, sec.labelEn)}
                      </button>
                    );
                  })}
                </div>
              </div>

              {modalProg && (
                <div className="rounded-lg border border-[var(--amber-line)] bg-[var(--surface-2)] px-3 py-2.5 space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="w-2 h-2 rounded-full bg-[var(--amber)] animate-pulse shrink-0" />
                      <span className="font-medium text-[var(--text)] truncate">{modalProg.message}</span>
                    </div>
                    <span className={`text-xs font-bold font-mono-tabular ${modalPct >= 100 ? 'text-[var(--green)]' : 'text-[var(--amber)]'}`}>
                      {modalPct}%
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-[var(--surface)] overflow-hidden border border-[var(--line)]">
                    <div
                      style={{ width: `${modalPct}%` }}
                      className={`h-full rounded-full transition-[width] duration-300 ease-out ${
                        modalPct >= 100 ? 'bg-[var(--green)]' : 'bg-[var(--amber)]'
                      }`}
                    />
                  </div>
                </div>
              )}
            </div>

            <div className="px-5 py-3.5 border-t border-[var(--line)] bg-[var(--surface-2)] flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-[var(--muted)]">
                {revisionSections.length === 0 || (!reason.trim() && attachedRecs.length === 0)
                  ? 'Isi instruksi (atau lampirkan saran) dan pilih minimal 1 seksi.'
                  : `Siap merevisi ${revisionSections.length} seksi${attachedRecs.length > 0 ? ` + ${attachedRecs.length} saran` : ''} (${revModel || defaultRevModelLabel}).`}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={revBusy}
                  onClick={() => setRevPanelOpen(false)}
                  className="h-[36px] px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] disabled:opacity-50"
                >
                  {tx('Batal', 'Cancel')}
                </button>
                <button
                  type="button"
                  disabled={decideMut.isPending || revisionSections.length === 0 || (!reason.trim() && attachedRecs.length === 0)}
                  onClick={() => decideMut.mutate({ decision: 'revise', reviseWithAi: true, sections: revisionSections })}
                  className="h-[36px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--amber)] text-slate-950 text-xs font-semibold hover:opacity-90 disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {revBusy
                    ? tx(`Merevisi (${modalPct}%)...`, `Revising (${modalPct}%)...`)
                    : revisionSections.length > 0
                      ? tx(`Jalankan Revisi AI (${revisionSections.length} seksi)`, `Run AI Revision (${revisionSections.length} sections)`)
                      : tx('Jalankan Revisi AI', 'Run AI Revision')}
                </button>
              </div>
            </div>
          </NativeDialog>
        );
      })()}

      {detail && (
        <>
          <RecommendationPickerModal
            open={recApplyOpen}
            onClose={() => setRecApplyOpen(false)}
            mode="apply"
            approvalId={detail.id}
            caseName={detail.caseName}
            severity={detail.severity}
            markdown={String(detail.data?.reportMarkdown ?? detail.data?.markdown ?? '')}
            busy={applyRecMut.isPending}
            onApplyMarkdown={async (nextMD) => {
              await applyRecMut.mutateAsync(nextMD);
            }}
            onToast={onToast}
          />

          <RecommendationPickerModal
            open={recAiPickerOpen}
            onClose={() => setRecAiPickerOpen(false)}
            mode="select"
            approvalId={detail.id}
            caseName={detail.caseName}
            severity={detail.severity}
            initialSelectedIds={attachedRecs.map((r) => r.id)}
            onConfirmSelection={(chosen) => {
              setAttachedRecs(chosen);
              if (chosen.length > 0) {
                setRevisionSections((secs) => (secs.includes('sec7') ? secs : [...secs, 'sec7']));
              }
            }}
            onToast={onToast}
          />
        </>
      )}
    </div>
  );
}
