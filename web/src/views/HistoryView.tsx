import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useI18n } from '../lib/i18n';
import {
  ChevronDown,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileJson,
  FileText,
  Mail,
  MoreHorizontal,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  deleteHistory,
  getHistory,
  getHistoryRawLog,
  getRunDetail,
  getStudioOverview,
  listHistory,
  listUserDirectory,
  reopenApproval,
  reportDocxUrl,
  reportPdfUrl,
  type HistoryEntry,
} from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { resolveCaseAttackerIPs } from '../lib/markdown';
import { buildIrisCaseUrl, formatIrisID } from '../lib/numbering';
import { formatDurationCompact, formatTimestampWIB } from '../lib/timing';
import { useDebouncedValue } from '../lib/useDebouncedValue';
import { DateTimeRangePicker } from '../components/ui/DateTimeRangePicker';
import { ReportPreviewModal } from '../components/ui/ReportPreviewModal';
import {
  EmptyState,
  NativeDialog,
  PaginationBar,
  SafeMarkdown,
  SectionCard,
  SeverityBadge,
  SlideDrawer,
  SourceEngineBadge,
  StatusPill,
} from '../components/ui/Primitives';

export function HistoryView({
  workspace,
  irisBaseUrl,
  irisApiVersion,
  initialPage = 1,
  activeReportId,
  onChangePage,
  onSelectReport,
  onInspectRun,
  onInspectIP,
  onOpenApproval,
  onSendEmail,
  onRepeatCase,
  onToast,
}: {
  workspace: 'asoc' | 'soc' | 'poc';
  irisBaseUrl?: string;
  irisApiVersion?: 'v2' | 'v3';
  initialPage?: number;
  activeReportId?: string | null;
  onChangePage?: (page: number) => void;
  onSelectReport?: (id: string | null) => void;
  onInspectRun: (runId: string) => void;
  onInspectIP: (ip: string) => void;
  onOpenApproval?: (approvalId: string) => void;
  onSendEmail?: (target: { source: 'history' | 'approval'; id: string }) => void;
  onRepeatCase?: (meta: { workspace: string; tenant?: string; ticketNumber?: string; irisCaseId?: string }) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const { tx, lang, locale } = useI18n();
  const qc = useQueryClient();
  const [search, setSearch] = useState('');
  const [searchInBody, setSearchInBody] = useState(false);
  const debouncedSearch = useDebouncedValue(search, 300);
  const [tenant, setTenant] = useState('all');
  const [mode, setMode] = useState('all');
  const [creator, setCreator] = useState('all');
  const [range, setRange] = useState<{ from: string; to: string }>({ from: '', to: '' });
  const [page, setPage] = useState(() => Math.max(1, initialPage));
  const [pageSize, setPageSize] = useState(10);
  const [localReportId, setLocalReportId] = useState<string | null>(null);
  const resolvedReportId = activeReportId !== undefined ? activeReportId : localReportId;
  const [pdfOpen, setPdfOpen] = useState(false);
  const [copyingLogId, setCopyingLogId] = useState<string | null>(null);
  const [drawerMoreOpen, setDrawerMoreOpen] = useState(false);
  const [showAllDrawerIPs, setShowAllDrawerIPs] = useState(false);
  const [reopenTarget, setReopenTarget] = useState<HistoryEntry | null>(null);
  const [reopenReason, setReopenReason] = useState('');
  const drawerMoreRef = useRef<HTMLDivElement>(null);
  const prevFiltersRef = useRef({
    workspace,
    tenant,
    mode,
    creator,
    search: debouncedSearch,
    searchInBody,
    from: range.from,
    to: range.to,
    pageSize,
  });

  const openReportDrawer = (id: string) => {
    setPdfOpen(false);
    if (onSelectReport) {
      onSelectReport(id);
    } else {
      setLocalReportId(id);
    }
  };

  const closeReportDrawer = () => {
    setPdfOpen(false);
    if (onSelectReport) {
      onSelectReport(null);
    } else {
      setLocalReportId(null);
    }
  };

  useEffect(() => {
    setPage(Math.max(1, initialPage));
  }, [initialPage]);

  useEffect(() => {
    setDrawerMoreOpen(false);
    setShowAllDrawerIPs(false);
  }, [resolvedReportId]);

  useEffect(() => {
    if (!drawerMoreOpen) return;
    const onDown = (e: MouseEvent) => {
      if (drawerMoreRef.current && !drawerMoreRef.current.contains(e.target as Node)) {
        setDrawerMoreOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawerMoreOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [drawerMoreOpen]);

  useEffect(() => {
    const prev = prevFiltersRef.current;
    const wsChanged = prev.workspace !== workspace;
    const filterChanged =
      wsChanged ||
      prev.tenant !== tenant ||
      prev.mode !== mode ||
      prev.creator !== creator ||
      prev.search !== debouncedSearch ||
      prev.searchInBody !== searchInBody ||
      prev.from !== range.from ||
      prev.to !== range.to ||
      prev.pageSize !== pageSize;
    prevFiltersRef.current = {
      workspace,
      tenant,
      mode,
      creator,
      search: debouncedSearch,
      searchInBody,
      from: range.from,
      to: range.to,
      pageSize,
    };
    if (wsChanged) {
      setTenant('all');
      setMode('all');
    }
    if (filterChanged && page !== 1) {
      setPage(1);
      onChangePage?.(1);
    }
  }, [workspace, tenant, mode, creator, debouncedSearch, searchInBody, range.from, range.to, pageSize, page, onChangePage]);

  const studioQ = useQuery({ queryKey: ['studio-overview'], queryFn: getStudioOverview, staleTime: 60_000 });
  const usersQ = useQuery({ queryKey: ['users-directory'], queryFn: listUserDirectory, staleTime: 60_000 });
  const tenants = useMemo(() => {
    const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === workspace);
    if (wp) return wp.tenants ?? [];
    return [];
  }, [studioQ.data, workspace]);

  const histQ = useQuery({
    queryKey: [
      'history',
      'list',
      workspace,
      tenant,
      mode,
      creator,
      debouncedSearch,
      searchInBody,
      range.from,
      range.to,
      page,
      pageSize,
    ],
    queryFn: () =>
      listHistory({
        workspace,
        tenant,
        mode,
        creator: creator === 'all' ? '' : creator,
        q: debouncedSearch,
        from: range.from,
        to: range.to,
        limit: pageSize,
        offset: (page - 1) * pageSize,
        summary: true,
        includeBody: searchInBody,
      }),
    placeholderData: keepPreviousData,
    staleTime: 60_000,
    gcTime: 10 * 60_000,
    refetchOnWindowFocus: false,
  });

  const reportDetailQ = useQuery({
    queryKey: ['history', 'detail', resolvedReportId],
    queryFn: () => getHistory(resolvedReportId!),
    enabled: Boolean(resolvedReportId),
    staleTime: 5 * 60_000,
    gcTime: 15 * 60_000,
    refetchOnWindowFocus: false,
  });

  const delMut = useMutation({
    mutationFn: deleteHistory,
    onSuccess: () => {
      closeReportDrawer();
      void qc.invalidateQueries({ queryKey: ['history'] });
      onToast('success', 'Entri riwayat dihapus & dicatat di Audit Trail');
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : 'Gagal menghapus riwayat'),
  });

  const reopenMut = useMutation({
    mutationFn: ({ targetId, note }: { targetId: string; note: string }) => reopenApproval(targetId, note),
    onSuccess: (r) => {
      setReopenTarget(null);
      setReopenReason('');
      closeReportDrawer();
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['rejections'] });
      void qc.invalidateQueries({ queryKey: ['run-detail'] });
      if (r.irisWarning) {
        onToast('info', `Case dibuka ulang ke Pending, namun reopen DFIR-IRIS gagal: ${r.irisWarning}`);
      } else {
        onToast(
          'success',
          `Case dibuka ulang ke Approval Pending${r.irisReopened ? ' (DFIR-IRIS dibuka ulang)' : ''} — siap diedit / retry node.`,
        );
      }
      if (r.approval?.id && onOpenApproval) {
        onOpenApproval(r.approval.id);
      }
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : 'Gagal membuka ulang case'),
  });

  const handleCopyRawLog = async (entryId: string) => {
    setCopyingLogId(entryId);
    try {
      const res = await getHistoryRawLog(entryId);
      const ok = await copyToClipboard(res.rawLog);
      onToast(ok ? 'success' : 'error', ok ? 'Raw log alert berhasil disalin ke clipboard' : 'Gagal menyalin raw log');
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Raw log tidak tersedia untuk entri ini');
    } finally {
      setCopyingLogId(null);
    }
  };

  const items = histQ.data?.items ?? [];
  const total = histQ.data?.total ?? items.length;
  const summaryEntry = resolvedReportId ? items.find((x) => x.id === resolvedReportId) ?? null : null;
  const drawerEntry = resolvedReportId ? reportDetailQ.data ?? summaryEntry : null;
  const drawerMD = drawerEntry?.data?.reportMarkdown ?? drawerEntry?.data?.markdown ?? '';
  const drawerHasReport = Boolean(drawerMD || drawerEntry?.data?.hasReport);

  useEffect(() => {
    if (page * pageSize >= total) return;
    const nextPage = page + 1;
    void qc.prefetchQuery({
      queryKey: [
        'history',
        'list',
        workspace,
        tenant,
        mode,
        creator,
        debouncedSearch,
        searchInBody,
        range.from,
        range.to,
        nextPage,
        pageSize,
      ],
      queryFn: () =>
        listHistory({
          workspace,
          tenant,
          mode,
          creator: creator === 'all' ? '' : creator,
          q: debouncedSearch,
          from: range.from,
          to: range.to,
          limit: pageSize,
          offset: (nextPage - 1) * pageSize,
          summary: true,
          includeBody: searchInBody,
        }),
      staleTime: 60_000,
    });
  }, [qc, page, pageSize, total, workspace, tenant, mode, creator, debouncedSearch, searchInBody, range.from, range.to]);

  const prefetchHistoryReport = (id: string) => {
    void qc.prefetchQuery({
      queryKey: ['history', 'detail', id],
      queryFn: () => getHistory(id),
      staleTime: 5 * 60_000,
    });
  };

  const prefetchRunInspect = (id: string) => {
    void qc.prefetchQuery({
      queryKey: ['run-detail', id],
      queryFn: () => getRunDetail(id, { lite: true }),
      staleTime: 5 * 60_000,
    });
  };
  const drawerCls = drawerEntry?.data?.reportClassification ?? drawerEntry?.data?.classification ?? '-';
  const drawerIPChips = useMemo(
    () => resolveCaseAttackerIPs(drawerEntry?.data as Record<string, unknown> | undefined, drawerMD),
    [drawerEntry?.data, drawerMD],
  );
  const repeatLabel = workspace !== 'soc' ? 'Ulangi' : 'Duplikat';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">{tx('Riwayat', 'History')}</h1>
        <span className="text-xs font-mono-tabular text-[var(--muted)]">{tx(`${total} kasus ditemukan`, `${total} case(s) found`)}</span>
      </div>

      {/* Unified Filter Bar */}
      <search className="rounded-xl glass-card p-3 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[230px]">
          <Search className="w-4 h-4 text-[var(--muted)] absolute left-3 top-2.5" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={
              searchInBody
                ? tx('Cari tiket, IRIS ID, nama case, atau isi konten laporan...', 'Search ticket, IRIS ID, case name, or report content...')
                : tx('Cari tiket, IRIS ID, nama case, tenant, atau pembuat...', 'Search ticket, IRIS ID, case name, tenant, or author...')
            }
            aria-label={tx('Cari riwayat', 'Search history')}
            className="w-full h-[38px] pl-9 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          />
        </div>

        <label
          title="Default hanya mencari di metadata (super cepat). Centang untuk ikut memindai isi Markdown laporan."
          className="h-[38px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text-2)] cursor-pointer select-none whitespace-nowrap"
        >
          <input
            type="checkbox"
            checked={searchInBody}
            onChange={(e) => setSearchInBody(e.target.checked)}
            className="rounded border-[var(--line-strong)]"
          />
          <span>{tx('Cari isi laporan', 'Search report body')}</span>
        </label>

        <DateTimeRangePicker from={range.from} to={range.to} onChange={setRange} />

        <select
          value={tenant}
          onChange={(e) => setTenant(e.target.value)}
          aria-label="Filter tenant"
          className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
        >
          <option value="all">{tx('Semua Tenant', 'All Tenants')}</option>
          {tenants.map((t) => (
            <option key={t.key} value={t.key}>
              {t.label}
            </option>
          ))}
        </select>

        {workspace !== 'soc' && (
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            aria-label="Filter mode"
            className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
          >
            <option value="all">{tx('Semua Mode', 'All Modes')}</option>
            <option value="reporting">Reporting</option>
            <option value="repeating">Repeating</option>
          </select>
        )}

        <select
          value={creator}
          onChange={(e) => setCreator(e.target.value)}
          aria-label="Filter pembuat"
          className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)] min-w-[165px]"
        >
          <option value="all">{tx('Semua Pembuat', 'All Authors')}</option>
          {(usersQ.data?.users ?? []).map((u) => (
            <option key={u.id} value={u.displayName || u.username}>
              {u.displayName || u.username} (@{u.username})
            </option>
          ))}
        </select>
      </search>

      {/* Diptera v2 Parity History Table */}
      <SectionCard noPadding>
        {items.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Clock className="w-5 h-5" />}
              title={tx('Riwayat tidak ditemukan', 'No history found')}
              description={tx('Coba ubah kata kunci pencarian, pembuat, tenant, atau rentang waktu WIB.', 'Try adjusting search keywords, author, tenant, or WIB time range.')}
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--line)] bg-[var(--surface-2)] text-[var(--muted)]">
                  <th className="py-3 px-4 font-semibold whitespace-nowrap">{tx('Waktu (WIB)', 'Time (WIB)')}</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Tenant</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">{tx('Tiket', 'Ticket')}</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">IRIS</th>
                  <th className="py-3 px-3 font-semibold">{tx('Case & Cuplikan Laporan', 'Case & Report Snippet')}</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Severity</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">{tx('Klasifikasi', 'Classification')}</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Status</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">{tx('Analis (Buat / Review)', 'Analyst (Author / Review)')}</th>
                  <th className="py-3 px-4 font-semibold text-right whitespace-nowrap">{tx('Aksi', 'Actions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {items.map((h) => {
                  const cls = h.data?.reportClassification ?? h.data?.classification ?? '-';
                  return (
                    <tr
                      key={h.id}
                      onMouseEnter={() => prefetchHistoryReport(h.id)}
                      onClick={() => openReportDrawer(h.id)}
                      className="hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
                    >
                      <td className="py-3 px-4 font-mono-tabular text-[var(--muted)] whitespace-nowrap">
                        <div>
                          {new Date(h.createdAt).toLocaleString('id-ID', {
                            day: '2-digit',
                            month: 'short',
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </div>
                        {(h.toApprovalMs !== undefined || h.totalDurationMs !== undefined) && (
                          <div className="mt-0.5 text-[11px] text-[var(--text-2)] flex items-center gap-1">
                            {h.toApprovalMs !== undefined && (
                              <span
                                title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(h.submittedAt, locale)} → ${tx('Siap Approval', 'Approval Ready')}: ${formatTimestampWIB(h.approvalReadyAt, locale)}`}
                              >
                                {tx('Proses', 'Proc')} {formatDurationCompact(h.toApprovalMs, lang)}
                              </span>
                            )}
                            {h.toApprovalMs !== undefined && h.totalDurationMs !== undefined && (
                              <span className="text-[var(--muted)]">·</span>
                            )}
                            {h.totalDurationMs !== undefined && (
                              <span
                                title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(h.submittedAt, locale)} → ${tx('Selesai Akhir', 'Completed')}: ${formatTimestampWIB(h.completedAt, locale)}`}
                                className="text-[var(--muted)]"
                              >
                                {tx('Total', 'Total')} {formatDurationCompact(h.totalDurationMs, lang)}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3 font-medium text-[var(--text)] whitespace-nowrap">{h.tenant || '-'}</td>
                      <td className="py-3 px-3 font-mono-tabular font-bold text-[var(--ws-accent-text)] whitespace-nowrap">
                        {h.ticketNumber || '-'}
                      </td>
                      <td className="py-3 px-3 font-mono-tabular text-[var(--text-2)] whitespace-nowrap">
                        {formatIrisID(h.irisCaseId)}
                      </td>
                      <td className="py-3 px-3 max-w-md">
                        <div className="font-medium text-[var(--text)] line-clamp-1">{h.caseName || 'Incident Case'}</div>
                        <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                          <span className="text-xs font-mono-tabular text-[var(--muted)] capitalize">{h.mode}</span>
                          <SourceEngineBadge engine={h.sourceEngine} id={h.id} compact />
                        </div>
                        {h.matchSnippet && (
                          <div className="mt-1 px-2 py-1 rounded bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] text-xs text-[var(--ws-accent-text)] font-mono-tabular line-clamp-2">
                            {h.matchSnippet}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <SeverityBadge severity={h.severity} />
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <StatusPill status={cls} label={cls} />
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <StatusPill status={h.approvalStatus || h.status} />
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div className="space-y-0.5 text-xs">
                          <div className="flex items-center gap-1.5">
                            <span className="px-1.5 py-0.2 rounded bg-[var(--control)] text-[var(--muted)] font-mono-tabular">Buat</span>
                            <span className="font-medium text-[var(--text)]">{h.createdByName || '-'}</span>
                          </div>
                          {h.reviewedByName ? (
                            <div className="flex items-center gap-1.5">
                              <span className="px-1.5 py-0.2 rounded bg-[var(--green-bg)] text-[var(--green)] font-mono-tabular">Review</span>
                              <span className="font-medium text-[var(--text-2)]">{h.reviewedByName}</span>
                            </div>
                          ) : (
                            <div className="text-[var(--muted)] font-mono-tabular">Belum direview</div>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => openReportDrawer(h.id)}
                            className="h-[30px] px-2.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text)]"
                          >
                            Buka
                          </button>
                          {h.hasRawLog && (
                            <button
                              type="button"
                              disabled={copyingLogId === h.id}
                              onClick={() => void handleCopyRawLog(h.id)}
                              title="Salin raw alert log JSON ke clipboard"
                              className="h-[30px] inline-flex items-center gap-1 px-2.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)] disabled:opacity-60"
                            >
                              <FileJson className="w-3.5 h-3.5" />
                              {copyingLogId === h.id ? 'Menyalin...' : 'Salin Log'}
                            </button>
                          )}
                          {onRepeatCase && (
                            <button
                              type="button"
                              onClick={() =>
                                onRepeatCase({
                                  workspace: h.workspace,
                                  tenant: h.tenant,
                                  ticketNumber: h.ticketNumber,
                                  irisCaseId: h.irisCaseId,
                                })
                              }
                              title={workspace !== 'soc' ? 'Ulangi case ini sebagai Repeating draft' : 'Duplikat metadata case ke antrean'}
                              className="h-[30px] inline-flex items-center gap-1 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] hover:opacity-90 text-xs font-semibold text-[var(--ws-accent-text)]"
                            >
                              <RotateCcw className="w-3.5 h-3.5" />
                              {repeatLabel}
                            </button>
                          )}
                          <button
                            type="button"
                            onMouseEnter={() => prefetchRunInspect(h.id)}
                            onClick={() => onInspectRun(h.id)}
                            title="Inspeksi Step Eksekusi"
                            aria-label="Inspeksi Step"
                            className="h-[30px] w-[30px] inline-flex items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]"
                          >
                            <Eye className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {total > 0 && (
          <PaginationBar
            total={total}
            page={page}
            pageSize={pageSize}
            onPageChange={(next) => {
              setPage(next);
              onChangePage?.(next);
            }}
            onPageSizeChange={(n) => setPageSize(n)}
          />
        )}
      </SectionCard>

      {/* Slide-Over Report Markdown Drawer */}
      <SlideDrawer
        open={Boolean(resolvedReportId)}
        onClose={closeReportDrawer}
        title={drawerEntry?.caseName || 'Detail Laporan'}
        subtitle={
          drawerEntry
            ? `${drawerEntry.ticketNumber || drawerEntry.id} · IRIS ${formatIrisID(drawerEntry.irisCaseId)} · ${drawerCls}`
            : resolvedReportId || undefined
        }
        wide
        resizable
        minWidth={520}
        maxWidth={1280}
        maxViewportRatio={0.88}
        defaultWidth={768}
        storageKey="mecoptera.drawer.history.w"
      >
        {!drawerEntry ? (
          <div className="p-8 text-center text-xs font-mono-tabular text-[var(--muted)]">
            {reportDetailQ.isError
              ? reportDetailQ.error instanceof Error
                ? reportDetailQ.error.message
                : 'Gagal memuat detail laporan.'
              : 'Memuat detail laporan...'}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="pb-3 border-b border-[var(--line)] space-y-2.5">
              {/* Row 1: Badges + Analis metadata + IRIS link */}
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={drawerEntry.severity} />
                    <StatusPill status={drawerCls} label={drawerCls} />
                    <StatusPill status={drawerEntry.approvalStatus || drawerEntry.status} />
                    <SourceEngineBadge engine={drawerEntry.sourceEngine} id={drawerEntry.id} />
                  </div>
                  <div className="text-xs font-mono-tabular text-[var(--muted)]">
                    Pembuat: <strong className="text-[var(--text)]">{drawerEntry.createdByName || '-'}</strong>
                    {' · '}
                    Reviewer: <strong className="text-[var(--text)]">{drawerEntry.reviewedByName || 'Belum direview'}</strong>
                    {(drawerEntry.toApprovalMs !== undefined || drawerEntry.totalDurationMs !== undefined) && (
                      <>
                        {drawerEntry.toApprovalMs !== undefined && (
                          <span
                            title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(drawerEntry.submittedAt, locale)} → ${tx('Siap Approval', 'Approval Ready')}: ${formatTimestampWIB(drawerEntry.approvalReadyAt, locale)}`}
                          >
                            {' · '}
                            {tx('Proses → Approval', 'Submit → Approval')}: <strong className="text-[var(--text)]">{formatDurationCompact(drawerEntry.toApprovalMs, lang)}</strong>
                          </span>
                        )}
                        {drawerEntry.totalDurationMs !== undefined && (
                          <span
                            title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(drawerEntry.submittedAt, locale)} → ${tx('Selesai Akhir', 'Completed')}: ${formatTimestampWIB(drawerEntry.completedAt, locale)}`}
                          >
                            {' · '}
                            {tx('Total', 'Total')}: <strong className="text-[var(--text)]">{formatDurationCompact(drawerEntry.totalDurationMs, lang)}</strong>
                          </span>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {(() => {
                  const irisHref = buildIrisCaseUrl(irisBaseUrl, drawerEntry.irisCaseId, irisApiVersion);
                  return irisHref ? (
                    <a
                      href={irisHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={`Buka DFIR-IRIS Case ${formatIrisID(drawerEntry.irisCaseId)} di tab baru`}
                      className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)] hover:opacity-90 shrink-0"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      IRIS {formatIrisID(drawerEntry.irisCaseId)}
                    </a>
                  ) : null;
                })()}
              </div>

              {/* Row 2: Segmented Document & Log Bar + Operations + Lainnya Menu */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-2.5 border-t border-[var(--line)]/60">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="inline-flex items-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] divide-x divide-[var(--line)] overflow-hidden">
                    {drawerHasReport && (
                      <>
                        <button
                          type="button"
                          onClick={() => setPdfOpen(true)}
                          className="h-[32px] inline-flex items-center gap-1.5 px-2.5 bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)] hover:opacity-90 transition-opacity"
                        >
                          <FileText className="w-3.5 h-3.5" />
                          Lihat PDF
                        </button>
                        <a
                          href={reportDocxUrl('history', drawerEntry.id)}
                          download
                          className="h-[32px] inline-flex items-center gap-1.5 px-2.5 text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] transition-colors"
                        >
                          <Download className="w-3.5 h-3.5" />
                          DOCX
                        </a>
                      </>
                    )}
                    {drawerMD && (
                      <button
                        type="button"
                        onClick={() => {
                          void copyToClipboard(drawerMD).then((ok) =>
                            onToast(ok ? 'success' : 'error', ok ? 'Markdown laporan disalin' : 'Gagal menyalin Markdown'),
                          );
                        }}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] transition-colors"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        Salin MD
                      </button>
                    )}
                    {drawerEntry.hasRawLog && (
                      <button
                        type="button"
                        disabled={copyingLogId === drawerEntry.id}
                        onClick={() => void handleCopyRawLog(drawerEntry.id)}
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] transition-colors disabled:opacity-50"
                      >
                        <FileJson className="w-3.5 h-3.5" />
                        {copyingLogId === drawerEntry.id ? 'Menyalin...' : 'Salin Log'}
                      </button>
                    )}
                  </div>

                  {(drawerEntry.sourceEngine || (drawerEntry.id.startsWith('run_') ? 'mecoptera' : 'diptera')) === 'mecoptera' && (
                    <button
                      type="button"
                      onClick={() => {
                        const targetId = drawerEntry.id;
                        setLocalReportId(null);
                        onInspectRun(targetId);
                      }}
                      className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)]"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      Inspeksi Step
                    </button>
                  )}

                  {drawerEntry.id.startsWith('run_') &&
                    drawerEntry.status !== 'waiting_approval' &&
                    drawerEntry.approvalStatus !== 'pending' && (
                      <button
                        type="button"
                        onClick={() => setReopenTarget(drawerEntry)}
                        title="Buka ulang case agar dapat diedit, direvisi AI, retry node, lalu di-approve & kirim ulang"
                        className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] hover:opacity-90 text-xs font-semibold"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        Buka Ulang Case
                      </button>
                    )}

                  {drawerHasReport && onSendEmail && (
                    <button
                      type="button"
                      onClick={() => {
                        const targetId = drawerEntry.id;
                        setLocalReportId(null);
                        onSendEmail({ source: 'history', id: targetId });
                      }}
                      title="Kirim laporan case ini via email ke alamat default atau email khusus tenant"
                      className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)] hover:opacity-90"
                    >
                      <Mail className="w-3.5 h-3.5" />
                      Kirim Email
                    </button>
                  )}

                  {onRepeatCase && (
                    <button
                      type="button"
                      onClick={() => {
                        const target = drawerEntry;
                        setLocalReportId(null);
                        onRepeatCase({
                          workspace: target.workspace,
                          tenant: target.tenant,
                          ticketNumber: target.ticketNumber,
                          irisCaseId: target.irisCaseId,
                        });
                      }}
                      className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)]"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      {repeatLabel}
                    </button>
                  )}
                </div>

                <div className="relative shrink-0" ref={drawerMoreRef}>
                  <button
                    type="button"
                    onClick={() => setDrawerMoreOpen((v) => !v)}
                    aria-expanded={drawerMoreOpen}
                    aria-haspopup="menu"
                    className="h-[32px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)] transition-colors"
                  >
                    <MoreHorizontal className="w-3.5 h-3.5" />
                    <span>Lainnya</span>
                    <ChevronDown className="w-3 h-3 opacity-75" />
                  </button>

                  {drawerMoreOpen && (
                    <div
                      role="menu"
                      className="mecoptera-pop-in absolute right-0 top-full mt-1.5 z-50 min-w-[185px] rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl ring-1 ring-black/20 p-1"
                    >
                      <button
                        type="button"
                        role="menuitem"
                        disabled={delMut.isPending}
                        onClick={() => {
                          setDrawerMoreOpen(false);
                          if (window.confirm(`Hapus riwayat ${drawerEntry.ticketNumber || drawerEntry.id}?`)) {
                            delMut.mutate(drawerEntry.id);
                          }
                        }}
                        className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-left text-xs font-semibold text-[var(--rose)] hover:bg-[var(--rose-bg)] transition-colors disabled:opacity-50"
                      >
                        <Trash2 className="w-3.5 h-3.5 shrink-0" />
                        <span>Hapus Riwayat</span>
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {drawerIPChips.length > 0 && (
              <div
                className={`flex flex-wrap items-center gap-1.5 ${
                  showAllDrawerIPs ? 'max-h-36 overflow-y-auto overscroll-contain pr-1' : ''
                }`}
              >
                <span className="text-xs text-[var(--muted)] mr-1">Indikator IP:</span>
                {(showAllDrawerIPs ? drawerIPChips : drawerIPChips.slice(0, 5)).map((chip) => {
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
                {drawerIPChips.length > 5 && (
                  <button
                    type="button"
                    onClick={() => setShowAllDrawerIPs((v) => !v)}
                    className="inline-flex items-center font-mono-tabular text-xs px-2.5 py-0.5 rounded-full border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] hover:opacity-90 font-semibold transition-opacity"
                  >
                    {showAllDrawerIPs ? 'Ringkas (Top 5)' : `Tampilkan semua (+${drawerIPChips.length - 5})`}
                  </button>
                )}
              </div>
            )}

            <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-4">
              {drawerMD ? (
                <SafeMarkdown markdown={drawerMD} />
              ) : reportDetailQ.isFetching ? (
                <div className="py-8 text-center text-xs font-mono-tabular text-[var(--muted)]">
                  Memuat konten laporan...
                </div>
              ) : (
                <div className="text-xs text-[var(--muted)] italic">Tidak ada konten Markdown pada entri ini.</div>
              )}
            </div>
          </div>
        )}
      </SlideDrawer>

      {drawerEntry && drawerHasReport && (
        <ReportPreviewModal
          open={pdfOpen}
          onClose={() => setPdfOpen(false)}
          title={drawerEntry.caseName || drawerEntry.ticketNumber || drawerEntry.id}
          pdfUrl={reportPdfUrl('history', drawerEntry.id, false)}
          docxUrl={reportDocxUrl('history', drawerEntry.id)}
        />
      )}

      {/* Reopen Case Confirmation Modal */}
      <NativeDialog
        open={Boolean(reopenTarget)}
        onClose={() => {
          if (!reopenMut.isPending) setReopenTarget(null);
        }}
        preventClose={reopenMut.isPending}
        closedBy={reopenMut.isPending ? 'none' : 'closerequest'}
        panelClassName="w-full max-w-lg rounded-2xl border border-[var(--amber-line)] bg-[var(--surface)] shadow-2xl overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-[var(--line)] bg-[var(--amber-bg)] flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <RotateCcw className="w-5 h-5 text-[var(--amber)] shrink-0 mt-0.5" />
            <div>
              <h1 className="text-base font-bold text-[var(--amber)] font-display">Buka Ulang Case dari Riwayat</h1>
              <p className="text-xs text-[var(--text-2)] mt-0.5">
                {reopenTarget ? `${reopenTarget.caseName || reopenTarget.ticketNumber} (IRIS ${formatIrisID(reopenTarget.irisCaseId)})` : ''}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={reopenMut.isPending}
            onClick={() => setReopenTarget(null)}
            aria-label="Tutup dialog"
            className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-3 text-xs text-[var(--text-2)]">
          <ul className="space-y-1.5 list-disc pl-5">
            <li>
              Case akan dipindahkan kembali ke antrean <strong className="text-[var(--text)]">Approval Pending</strong> untuk diedit inline, direvisi AI, atau di-retry dari node pipeline.
            </li>
            <li>Case DFIR-IRIS akan dicoba dibuka ulang jika sebelumnya sudah berstatus Closed.</li>
            <li>Status delivery akan di-reset agar laporan hasil perubahan dapat dikirim ulang saat disetujui kembali.</li>
          </ul>
          <div className="space-y-1.5 pt-1">
            <label className="block text-xs font-medium text-[var(--text)]">Catatan pembukaan ulang (opsional)</label>
            <input
              type="text"
              value={reopenReason}
              onChange={(e) => setReopenReason(e.target.value)}
              placeholder="Mis. Revisi tabel kronologi atau retry node AI sebelum kirim ulang..."
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>
        </div>

        <div className="px-5 py-3.5 border-t border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={reopenMut.isPending}
            onClick={() => setReopenTarget(null)}
            className="h-[36px] px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-medium text-[var(--text-2)] hover:bg-[var(--surface-hover)] disabled:opacity-50"
          >
            Batal
          </button>
          <button
            type="button"
            disabled={reopenMut.isPending || !reopenTarget}
            onClick={() => {
              if (!reopenTarget) return;
              reopenMut.mutate({ targetId: reopenTarget.id, note: reopenReason });
            }}
            className="h-[36px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold disabled:opacity-50"
          >
            {reopenMut.isPending ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <RotateCcw className="w-3.5 h-3.5" />}
            {reopenMut.isPending ? 'Membuka Ulang...' : 'Konfirmasi & Buka di Approval'}
          </button>
        </div>
      </NativeDialog>
    </div>
  );
}
