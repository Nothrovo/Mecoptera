import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useI18n } from '../lib/i18n';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  FileText,
  Mail,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { ReportPreviewModal } from '../components/ui/ReportPreviewModal';
import { EmptyState, PaginationBar, SectionCard, SeverityBadge, StatusPill } from '../components/ui/Primitives';
import { useDebouncedValue } from '../lib/useDebouncedValue';
import {
  getApproval,
  getEmailDefaultRecipients,
  getHistory,
  getStudioOverview,
  listApprovals,
  listHistory,
  listManualEmails,
  previewManualEmail,
  reportDocxUrl,
  reportPdfUrl,
  retryManualEmail,
  sendManualEmail,
  type ApprovalItem,
  type HistoryEntry,
} from '../lib/api';
import { formatIrisID } from '../lib/numbering';

interface SelectableCase {
  sourceType: 'history' | 'approval';
  sourceId: string;
  ticketNumber: string;
  irisCaseId: string;
  caseName: string;
  tenant: string;
  severity: string;
  classification: string;
  status: string;
  createdAt: string;
}

function splitEmailTokens(raw: string): string[] {
  return raw
    .split(/[,;\n\r]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function mapHistoryToCase(h: HistoryEntry): SelectableCase {
  const cls = String(h.data?.reportClassification || h.data?.classification || h.data?.lockedClassification || 'True Positive');
  return {
    sourceType: 'history',
    sourceId: h.id,
    ticketNumber: h.ticketNumber || h.id,
    irisCaseId: h.irisCaseId || '',
    caseName: h.caseName || h.ticketNumber || h.id,
    tenant: h.tenant || '',
    severity: h.severity || 'Medium',
    classification: cls,
    status: h.approvalStatus || h.status || '',
    createdAt: h.createdAt,
  };
}

function mapApprovalToCase(a: ApprovalItem): SelectableCase {
  const cls = String(a.data?.classification || a.data?.lockedClassification || a.data?.reportClassification || 'True Positive');
  return {
    sourceType: 'approval',
    sourceId: a.id,
    ticketNumber: String(a.data?.ticketNumber || a.jobId || a.id),
    irisCaseId: a.irisCaseId || '',
    caseName: a.caseName || a.id,
    tenant: a.tenant || '',
    severity: a.severity || 'Medium',
    classification: cls,
    status: a.status,
    createdAt: a.createdAt,
  };
}

function recipientSourceLabel(source: string): string {
  switch (source) {
    case 'workspace_profile':
      return 'Profil Tenant Workspace';
    case 'smtp_config':
      return 'Vault SMTP Recipients';
    case 'iris_contacts':
      return 'Kontak DFIR-IRIS';
    case 'sandbox':
      return 'Simulasi Sandbox';
    default:
      return 'Belum dikonfigurasi';
  }
}

type CaseTimePreset = '1d' | '3d' | '7d' | '30d' | 'all';

function formatWIBInput(d: Date): string {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${y}-${m}-${day}T${hh}:${mm}`;
}

function buildPresetFromWIB(preset: CaseTimePreset): string {
  if (preset === 'all') return '';
  const now = new Date();
  const wibNow = new Date(now.getTime() + now.getTimezoneOffset() * 60000 + 7 * 3600000);
  const days = preset === '1d' ? 1 : preset === '3d' ? 3 : preset === '7d' ? 7 : 30;
  const start = new Date(wibNow.getTime() - days * 24 * 3600000);
  return formatWIBInput(start);
}

function caseTimeWindowLabel(preset: CaseTimePreset): string {
  switch (preset) {
    case '1d':
      return '1 hari terakhir';
    case '3d':
      return '3 hari terakhir';
    case '7d':
      return '7 hari terakhir';
    case '30d':
      return '30 hari terakhir';
    case 'all':
      return 'Semua waktu';
  }
}

export function EmailSenderView({
  workspace,
  initialSource,
  initialId,
  onToast,
}: {
  workspace: 'asoc' | 'soc' | 'poc';
  initialSource?: 'history' | 'approval' | 'run';
  initialId?: string;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const { tx } = useI18n();
  const qc = useQueryClient();

  const [sourceTab, setSourceTab] = useState<'history' | 'approval'>(
    initialSource === 'approval' ? 'approval' : 'history',
  );
  const [caseSearch, setCaseSearch] = useState('');
  const debouncedCaseSearch = useDebouncedValue(caseSearch, 300);
  const [caseTimePreset, setCaseTimePreset] = useState<CaseTimePreset>('1d');
  const [caseFrom, setCaseFrom] = useState<string>(() => buildPresetFromWIB('1d'));
  const [selectedCase, setSelectedCase] = useState<SelectableCase | null>(null);

  const selectCasePreset = (preset: CaseTimePreset) => {
    setCaseTimePreset(preset);
    setCaseFrom(buildPresetFromWIB(preset));
  };

  const [targetTenant, setTargetTenant] = useState('');
  const [customToRaw, setCustomToRaw] = useState('');
  const [ccRaw, setCcRaw] = useState('');
  const [subject, setSubject] = useState('');
  const [introNote, setIntroNote] = useState('');
  const [notifyTelegram, setNotifyTelegram] = useState(false);
  const [crossTenantConfirmed, setCrossTenantConfirmed] = useState(false);
  const [pdfModalOpen, setPdfModalOpen] = useState(false);

  const [histSearch, setHistSearch] = useState('');
  const debouncedHistSearch = useDebouncedValue(histSearch, 300);
  const [histPage, setHistPage] = useState(1);
  const [histPageSize, setHistPageSize] = useState(10);

  const studioQ = useQuery({ queryKey: ['studio-overview'], queryFn: getStudioOverview, staleTime: 60_000 });
  const tenants = useMemo(() => {
    const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === workspace);
    return wp?.tenants ?? [];
  }, [studioQ.data, workspace]);

  const historyListQ = useQuery({
    queryKey: ['email-case-picker', 'history', workspace, debouncedCaseSearch, caseFrom],
    queryFn: () =>
      listHistory({
        workspace,
        q: debouncedCaseSearch,
        from: caseFrom || undefined,
        limit: 50,
        offset: 0,
        summary: true,
        includeBody: false,
      }),
    enabled: sourceTab === 'history',
    staleTime: 60_000,
  });

  const approvalListQ = useQuery({
    queryKey: ['email-case-picker', 'approval', workspace, debouncedCaseSearch, caseFrom],
    queryFn: () =>
      listApprovals({
        workspace,
        status: 'all',
        q: debouncedCaseSearch,
        from: caseFrom || undefined,
        limit: 50,
        offset: 0,
        summary: true,
      }),
    enabled: sourceTab === 'approval',
    staleTime: 60_000,
  });

  const selectableCases = useMemo<SelectableCase[]>(() => {
    if (sourceTab === 'approval') {
      return (approvalListQ.data?.items ?? [])
        .filter((a) => Boolean(a.data?.hasReport || a.data?.reportMarkdown || a.data?.markdown))
        .map(mapApprovalToCase);
    }
    return (historyListQ.data?.items ?? [])
      .filter((h) => Boolean(h.data?.hasReport || h.data?.reportMarkdown || h.data?.markdown))
      .map(mapHistoryToCase);
  }, [sourceTab, historyListQ.data, approvalListQ.data]);

  const applyCaseSelection = (c: SelectableCase) => {
    setSelectedCase(c);
    const matched = tenants.find(
      (t) =>
        t.key.toLowerCase() === c.tenant.toLowerCase() || t.label.toLowerCase() === c.tenant.toLowerCase(),
    );
    setTargetTenant(matched ? matched.key : c.tenant);
    setSubject(c.caseName);
    setCrossTenantConfirmed(false);
  };

  // Pre-fill when navigated from History/Approval shortcut or URL query (?source=...&id=...)
  useEffect(() => {
    if (!initialId) return;
    let active = true;
    const src = initialSource === 'approval' ? 'approval' : 'history';
    setSourceTab(src);

    (async () => {
      try {
        if (src === 'approval') {
          const res = await getApproval(initialId);
          if (active && res.approval) {
            applyCaseSelection(mapApprovalToCase(res.approval));
          }
        } else {
          const entry = await getHistory(initialId);
          if (active && entry?.id) {
            applyCaseSelection(mapHistoryToCase(entry));
          }
        }
      } catch {
        // Fallback: user can still pick manually from the list
      }
    })();

    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialSource, initialId]);

  const tenantOptions = useMemo(() => {
    const opts = tenants.map((t) => ({ value: t.key, label: t.label || t.key }));
    if (
      selectedCase?.tenant &&
      !opts.some(
        (o) =>
          o.value.toLowerCase() === selectedCase.tenant.toLowerCase() ||
          o.label.toLowerCase() === selectedCase.tenant.toLowerCase(),
      )
    ) {
      opts.unshift({ value: selectedCase.tenant, label: `${selectedCase.tenant} (Pemilik Case)` });
    }
    return opts;
  }, [tenants, selectedCase?.tenant]);

  const defaultRecipientsQ = useQuery({
    queryKey: ['email-default-recipients', workspace, targetTenant, selectedCase?.irisCaseId || ''],
    queryFn: () =>
      getEmailDefaultRecipients({
        workspace,
        tenant: targetTenant,
        irisCaseId: selectedCase?.irisCaseId,
      }),
    enabled: Boolean(targetTenant),
  });

  const customToTokens = useMemo(() => splitEmailTokens(customToRaw), [customToRaw]);
  const ccTokens = useMemo(() => splitEmailTokens(ccRaw), [ccRaw]);

  // Debounce preview request so typing subject/emails/notes stays responsive
  const [debouncedPreviewParams, setDebouncedPreviewParams] = useState<{
    sourceType: 'history' | 'approval';
    sourceId: string;
    targetTenant: string;
    customTo: string[];
    cc: string[];
    subject: string;
    introNote: string;
  } | null>(null);

  useEffect(() => {
    if (!selectedCase) {
      setDebouncedPreviewParams(null);
      return;
    }
    const timer = window.setTimeout(() => {
      setDebouncedPreviewParams({
        sourceType: selectedCase.sourceType,
        sourceId: selectedCase.sourceId,
        targetTenant: targetTenant || selectedCase.tenant,
        customTo: customToTokens,
        cc: ccTokens,
        subject: subject.trim() || selectedCase.caseName,
        introNote: introNote.trim(),
      });
    }, 280);
    return () => window.clearTimeout(timer);
  }, [selectedCase, targetTenant, customToTokens, ccTokens, subject, introNote]);

  const previewQ = useQuery({
    queryKey: ['email-preview', workspace, debouncedPreviewParams],
    queryFn: () =>
      previewManualEmail({
        workspace,
        sourceType: debouncedPreviewParams!.sourceType,
        sourceId: debouncedPreviewParams!.sourceId,
        targetTenant: debouncedPreviewParams!.targetTenant,
        customTo: debouncedPreviewParams!.customTo,
        cc: debouncedPreviewParams!.cc,
        subject: debouncedPreviewParams!.subject,
        introNote: debouncedPreviewParams!.introNote,
      }),
    enabled: Boolean(debouncedPreviewParams),
    retry: false,
  });

  const emailHistQ = useQuery({
    queryKey: ['manual-emails', workspace, debouncedHistSearch, histPage, histPageSize],
    queryFn: () =>
      listManualEmails({
        workspace,
        q: debouncedHistSearch,
        limit: histPageSize,
        offset: (histPage - 1) * histPageSize,
      }),
  });

  const sendMut = useMutation({
    mutationFn: () =>
      sendManualEmail({
        workspace,
        sourceType: selectedCase!.sourceType,
        sourceId: selectedCase!.sourceId,
        targetTenant: targetTenant || selectedCase!.tenant,
        customTo: customToTokens,
        cc: ccTokens,
        subject: subject.trim() || selectedCase!.caseName,
        introNote: introNote.trim(),
        notifyTelegram,
      }),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['manual-emails'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
      const d = res.dispatch;
      const toStr = (d?.toEmails ?? []).join(', ');
      onToast(
        'success',
        d?.status === 'sandbox_simulated'
          ? `Simulasi kirim email manual berhasil (${toStr})`
          : `Email laporan berhasil dikirim ke ${toStr}`,
      );
    },
    onError: (err) => {
      void qc.invalidateQueries({ queryKey: ['manual-emails'] });
      onToast('error', err instanceof Error ? err.message : 'Gagal mengirim email laporan');
    },
  });

  const retryMut = useMutation({
    mutationFn: (id: string) => retryManualEmail(id),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['manual-emails'] });
      onToast('success', `Kirim ulang berhasil ke ${(res.dispatch?.toEmails ?? []).join(', ')}`);
    },
    onError: (err) => {
      void qc.invalidateQueries({ queryKey: ['manual-emails'] });
      onToast('error', err instanceof Error ? err.message : 'Kirim ulang email gagal');
    },
  });

  const preview = previewQ.data?.preview;
  const isCrossTenant = useMemo(() => {
    if (!selectedCase || !targetTenant) return false;
    const owner = selectedCase.tenant.trim().toLowerCase();
    const target = targetTenant.trim().toLowerCase();
    if (!owner || !target) return false;
    if (owner === target) return false;
    const matchedOwner = tenants.find(
      (t) => t.key.toLowerCase() === owner || t.label.toLowerCase() === owner,
    );
    if (matchedOwner && matchedOwner.key.toLowerCase() === target) {
      return false;
    }
    return true;
  }, [selectedCase, targetTenant, tenants]);

  const effectiveTo = preview?.to ?? (customToTokens.length > 0 ? customToTokens : defaultRecipientsQ.data?.defaultEmails ?? []);
  const canSend =
    Boolean(selectedCase) &&
    effectiveTo.length > 0 &&
    !previewQ.isError &&
    (!isCrossTenant || crossTenantConfirmed) &&
    !sendMut.isPending;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">
            {tx('Kirim Email Laporan', 'Send Report Email')}
          </h1>
          <p className="text-xs text-[var(--muted)] mt-0.5">
            {tx(
              'Kirim ulang atau teruskan laporan insiden PDF ke email default tenant maupun alamat email pengganti (PIC baru).',
              'Resend or forward incident PDF reports to the default tenant email or a custom recipient address.',
            )}
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)]">
          <Mail className="w-3.5 h-3.5" />
          Workspace {workspace.toUpperCase()}
        </span>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* Left Column: Composer Form */}
        <SectionCard
          className="xl:col-span-6 h-full"
          title={tx('1. Pilih Case & Penerima Email', '1. Select Case & Email Recipient')}
          subtitle={tx(
            'Pilih laporan case, tentukan tenant tujuan, lalu kosongkan override untuk memakai email default atau isi email baru.',
            'Select a case report and tenant, leave override empty for the default email or enter a custom recipient.',
          )}
        >
          <div className="space-y-4">
            {/* Step 1: Case Picker */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="text-xs font-semibold text-[var(--text)]">{tx('Laporan Case', 'Case Report')}</label>
                <div
                  role="group"
                  aria-label="Sumber Laporan Case"
                  className="inline-flex rounded-lg border border-[var(--line-strong)] bg-[var(--switch-track)] p-0.5 gap-0.5 text-xs"
                >
                  {(['history', 'approval'] as const).map((tab) => {
                    const active = sourceTab === tab;
                    return (
                      <button
                        key={tab}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setSourceTab(tab)}
                        className={`px-2.5 py-1 rounded-md border font-semibold transition-colors ${
                          active
                            ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)] shadow-xs'
                            : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
                        }`}
                      >
                        {tab === 'history' ? 'Riwayat' : 'Antrean Approval'}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[var(--muted)] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={caseSearch}
                  onChange={(e) => setCaseSearch(e.target.value)}
                  placeholder="Cari tiket, IRIS ID, nama case, atau tenant..."
                  className="w-full h-[36px] pl-8 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                />
              </div>

              <div className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line)]">
                {(
                  [
                    ['1d', '1 Hari'],
                    ['3d', '3 Hari'],
                    ['7d', '7 Hari'],
                    ['30d', '30 Hari'],
                    ['all', 'Semua'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={caseTimePreset === key}
                    onClick={() => selectCasePreset(key)}
                    className={`px-2.5 py-1 rounded-md text-[11px] border transition-colors ${
                      caseTimePreset === key
                        ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold shadow-xs'
                        : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60 font-medium'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--muted)]">
                <span>
                  Menampilkan <strong className="text-[var(--text-2)]">{selectableCases.length}</strong> laporan (
                  {caseTimeWindowLabel(caseTimePreset)})
                </span>
                {(historyListQ.isFetching || approvalListQ.isFetching) && <span>Memuat...</span>}
              </div>

              <div className="max-h-48 overflow-y-auto overscroll-contain rounded-xl border border-[var(--line)] bg-[var(--surface-2)] divide-y divide-[var(--line)]/70">
                {selectableCases.length === 0 ? (
                  <div className="p-4 text-center text-xs text-[var(--muted)] space-y-2">
                    <div>
                      {historyListQ.isLoading || approvalListQ.isLoading
                        ? 'Memuat daftar laporan...'
                        : `Tidak ada laporan case pada rentang ${caseTimeWindowLabel(caseTimePreset)}.`}
                    </div>
                    {!(historyListQ.isLoading || approvalListQ.isLoading) && Boolean(caseFrom) && (
                      <div className="flex items-center justify-center gap-2">
                        <button
                          type="button"
                          onClick={() => selectCasePreset('7d')}
                          className="px-2.5 py-1 rounded-md border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[11px] font-medium text-[var(--text-2)]"
                        >
                          7 Hari Terakhir
                        </button>
                        <button
                          type="button"
                          onClick={() => selectCasePreset('all')}
                          className="px-2.5 py-1 rounded-md border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[11px] font-medium text-[var(--ws-accent-text)]"
                        >
                          Semua Waktu
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  selectableCases.map((c) => {
                    const active = selectedCase?.sourceId === c.sourceId && selectedCase?.sourceType === c.sourceType;
                    const createdLabel = c.createdAt
                      ? new Date(c.createdAt).toLocaleString('id-ID', {
                          day: '2-digit',
                          month: 'short',
                          hour: '2-digit',
                          minute: '2-digit',
                        })
                      : '';
                    return (
                      <button
                        key={`${c.sourceType}:${c.sourceId}`}
                        type="button"
                        onClick={() => applyCaseSelection(c)}
                        className={`w-full text-left px-3 py-2.5 transition-colors flex items-start justify-between gap-2 ${
                          active
                            ? 'bg-[var(--ws-accent-soft)] border-l-2 border-l-[var(--ws-accent)]'
                            : 'hover:bg-[var(--surface-hover)]'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-[var(--text)] truncate">{c.caseName}</div>
                          <div className="text-[11px] font-mono-tabular text-[var(--muted)] mt-0.5 flex flex-wrap items-center gap-x-2">
                            <span>{c.ticketNumber}</span>
                            {c.irisCaseId && <span>· IRIS {formatIrisID(c.irisCaseId)}</span>}
                            <span>· {c.tenant || '-'}</span>
                            {createdLabel && <span>· {createdLabel}</span>}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <SeverityBadge severity={c.severity} />
                          <StatusPill status={c.status || 'completed'} />
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </div>

            {selectedCase && (
              <>
                {/* Status / Classification Warning Badges */}
                {(preview?.notApproved || preview?.isFalsePositive) && (
                  <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] px-3 py-2.5 text-xs text-[var(--amber)] flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <div className="space-y-0.5">
                      {preview.notApproved && (
                        <div>
                          Case ini belum berstatus <strong>Approved / Completed</strong> ({selectedCase.status || 'pending'}). Pastikan laporan sudah siap dikirim ke tenant.
                        </div>
                      )}
                      {preview.isFalsePositive && (
                        <div>
                          Klasifikasi case adalah <strong>False Positive</strong> (umumnya tidak dikirim otomatis ke klien). Pengiriman manual tetap diizinkan bila dibutuhkan.
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Step 2: Target Tenant + Default Email Display */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="target-tenant-select" className="text-xs font-semibold text-[var(--text)]">
                      Tenant Tujuan
                    </label>
                    <span className="text-[11px] text-[var(--muted)]">
                      Pemilik case: <strong className="text-[var(--text-2)]">{selectedCase.tenant || '-'}</strong>
                    </span>
                  </div>
                  <select
                    id="target-tenant-select"
                    value={targetTenant}
                    onChange={(e) => {
                      setTargetTenant(e.target.value);
                      setCrossTenantConfirmed(false);
                    }}
                    className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                  >
                    <option value="">-- Pilih Tenant --</option>
                    {tenantOptions.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>

                  {/* Default Email Display Box */}
                  <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-1.5">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-semibold text-[var(--text-2)]">Email Default Tenant</span>
                      <span className="font-mono-tabular text-[var(--muted)]">
                        {defaultRecipientsQ.isFetching
                          ? 'Memuat...'
                          : recipientSourceLabel(defaultRecipientsQ.data?.source || 'none')}
                      </span>
                    </div>
                    {defaultRecipientsQ.data && defaultRecipientsQ.data.defaultEmails.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {defaultRecipientsQ.data.defaultEmails.map((em) => (
                          <span
                            key={em}
                            className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-mono-tabular border ${
                              customToTokens.length > 0
                                ? 'border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] line-through'
                                : 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)] font-semibold'
                            }`}
                          >
                            {em}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <div className="text-xs text-[var(--amber)]">
                        Tenant ini belum memiliki email default. Masukkan email tujuan secara manual di bawah.
                      </div>
                    )}
                    {defaultRecipientsQ.data && !defaultRecipientsQ.data.smtpConfigured && !preview?.sandboxMode && (
                      <div className="text-[11px] text-[var(--rose)]">
                        Peringatan: SMTP host belum dikonfigurasi di Pengaturan Vault (`smtp_config`).
                      </div>
                    )}
                  </div>

                  {/* Cross-Tenant Guardrail */}
                  {isCrossTenant && (
                    <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] p-3 space-y-2 text-xs text-[var(--amber)]">
                      <div className="flex items-start gap-2">
                        <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                        <span>
                          <strong>Peringatan Cross-Tenant:</strong> Tenant tujuan (<strong>{targetTenant}</strong>) berbeda dari pemilik laporan (<strong>{selectedCase.tenant}</strong>). Pastikan dokumen tidak salah kirim ke organisasi lain.
                        </span>
                      </div>
                      <label className="flex items-start gap-2 cursor-pointer text-[var(--text)]">
                        <input
                          type="checkbox"
                          checked={crossTenantConfirmed}
                          onChange={(e) => setCrossTenantConfirmed(e.target.checked)}
                          className="mt-0.5"
                        />
                        <span>Saya memastikan laporan ini memang ditujukan ke tenant <strong>{targetTenant}</strong>.</span>
                      </label>
                    </div>
                  )}
                </div>

                {/* Step 3: Override Email To & CC */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label htmlFor="override-to-input" className="text-xs font-semibold text-[var(--text)]">
                      Override Email Tujuan (To) — Opsional
                    </label>
                    <textarea
                      id="override-to-input"
                      rows={2}
                      value={customToRaw}
                      onChange={(e) => setCustomToRaw(e.target.value)}
                      placeholder="Kosongkan untuk pakai email default tenant, atau isi email baru (pisah koma/baris)..."
                      className="w-full p-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-mono-tabular text-[var(--text)]"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label htmlFor="cc-input" className="text-xs font-semibold text-[var(--text)]">
                      CC — Opsional
                    </label>
                    <textarea
                      id="cc-input"
                      rows={2}
                      value={ccRaw}
                      onChange={(e) => setCcRaw(e.target.value)}
                      placeholder="Mis. manager@tenant.id, lead@csirt.id (opsional)..."
                      className="w-full p-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-mono-tabular text-[var(--text)]"
                    />
                  </div>
                </div>

                {/* Step 4: Subject & Intro Note */}
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <label htmlFor="email-subject-input" className="text-xs font-semibold text-[var(--text)]">
                      Subject Email
                    </label>
                    <input
                      id="email-subject-input"
                      type="text"
                      value={subject}
                      onChange={(e) => setSubject(e.target.value)}
                      placeholder={selectedCase.caseName}
                      className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label htmlFor="email-intro-input" className="text-xs font-semibold text-[var(--text)]">
                      Catatan Pengantar (Opsional)
                    </label>
                    <textarea
                      id="email-intro-input"
                      rows={2}
                      value={introNote}
                      onChange={(e) => setIntroNote(e.target.value)}
                      placeholder="Mis. Terlampir kami kirimkan ulang laporan insiden ke alamat email PIC sesuai permintaan tim Bapak/Ibu..."
                      className="w-full p-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                    />
                  </div>
                </div>

                {previewQ.isError && (
                  <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] px-3 py-2 text-xs text-[var(--rose)]">
                    {previewQ.error instanceof Error ? previewQ.error.message : 'Format alamat email tidak valid'}
                  </div>
                )}

                <label className="flex items-center gap-2 text-xs text-[var(--text-2)] cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={notifyTelegram}
                    onChange={(e) => setNotifyTelegram(e.target.checked)}
                  />
                  <span>Kirim notifikasi Telegram setelah email berhasil/gagal dikirim</span>
                </label>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[var(--line)]">
                  <button
                    type="button"
                    onClick={() => setPdfModalOpen(true)}
                    className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-medium text-[var(--text-2)]"
                  >
                    <FileText className="w-3.5 h-3.5" />
                    Lihat Lampiran PDF
                  </button>

                  <button
                    type="button"
                    disabled={!canSend}
                    onClick={() => sendMut.mutate()}
                    className="h-[36px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--ws-accent)] hover:opacity-90 text-white text-xs font-semibold disabled:opacity-45"
                  >
                    {sendMut.isPending ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Send className="w-3.5 h-3.5" />
                    )}
                    {sendMut.isPending ? 'Merender PDF & Mengirim...' : 'Kirim Email Laporan'}
                  </button>
                </div>
              </>
            )}
          </div>
        </SectionCard>

        {/* Right Column: Live Email Preview */}
        <SectionCard
          className="xl:col-span-6 h-full"
          bodyClassName="flex flex-col"
          title="2. Pratinjau Email & Penerima Efektif"
          subtitle="Tampilan HTML aktual yang akan diterima tenant beserta lampiran PDF."
        >
          {!selectedCase ? (
            <EmptyState
              className="flex-1 justify-center min-h-[300px]"
              icon={<Mail className="w-6 h-6" />}
              title="Belum ada case dipilih"
              description="Pilih salah satu laporan case di panel kiri untuk melihat pratinjau penerima efektif dan isi email HTML."
            />
          ) : (
            <div className="flex flex-col flex-1 gap-3 min-h-0">
              <div className="shrink-0 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[var(--muted)]">Mode Pengiriman:</span>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${
                      (preview?.recipientMode || (customToTokens.length > 0 ? 'custom_override' : 'tenant_default')) ===
                      'custom_override'
                        ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
                        : 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                    }`}
                  >
                    {(preview?.recipientMode || (customToTokens.length > 0 ? 'custom_override' : 'tenant_default')) ===
                    'custom_override'
                      ? 'Override Email Manual'
                      : 'Email Default Tenant'}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[var(--muted)] min-w-[68px]">To:</span>
                  {effectiveTo.length > 0 ? (
                    effectiveTo.map((em) => (
                      <span
                        key={em}
                        className="px-2 py-0.5 rounded-md bg-[var(--surface)] border border-[var(--line-strong)] font-mono-tabular text-[11px] text-[var(--text)]"
                      >
                        {em}
                      </span>
                    ))
                  ) : (
                    <span className="text-[var(--rose)] italic">Belum ada penerima To</span>
                  )}
                </div>

                {(preview?.cc?.length ?? ccTokens.length) > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[var(--muted)] min-w-[68px]">CC:</span>
                    {(preview?.cc ?? ccTokens).map((em) => (
                      <span
                        key={em}
                        className="px-2 py-0.5 rounded-md bg-[var(--surface)] border border-[var(--line)] font-mono-tabular text-[11px] text-[var(--text-2)]"
                      >
                        {em}
                      </span>
                    ))}
                  </div>
                )}

                <div className="flex items-start gap-1.5">
                  <span className="text-[var(--muted)] min-w-[68px]">Subject:</span>
                  <span className="font-semibold text-[var(--text)]">{preview?.subject || subject || selectedCase.caseName}</span>
                </div>

                <div className="flex items-center gap-1.5">
                  <span className="text-[var(--muted)] min-w-[68px]">Lampiran:</span>
                  <span className="inline-flex items-center gap-1 font-mono-tabular text-[11px] text-[var(--ws-accent-text)]">
                    <FileText className="w-3 h-3" />
                    {preview?.pdfFilename || `${selectedCase.ticketNumber}-${targetTenant || 'case'}.pdf`}
                  </span>
                </div>
              </div>

              {previewQ.isFetching && !preview ? (
                <div className="flex-1 min-h-[500px] flex items-center justify-center rounded-xl border border-[var(--line)] bg-[var(--surface-2)] text-xs text-[var(--muted)]">
                  Menyiapkan pratinjau email...
                </div>
              ) : preview?.htmlBody ? (
                <iframe
                  title="Pratinjau Email HTML"
                  sandbox=""
                  srcDoc={preview.htmlBody}
                  className="w-full flex-1 min-h-[500px] rounded-xl border border-[var(--line-strong)] bg-white"
                />
              ) : null}
            </div>
          )}
        </SectionCard>
      </div>

      {/* Bottom Panel: Manual Email Dispatch History */}
      <SectionCard
        title="Riwayat Pengiriman Email Manual"
        subtitle="Catatan pengiriman email manual per case beserta mode penerima, pengirim, dan tombol kirim ulang bila gagal."
        action={
          <div className="relative w-64">
            <Search className="w-3.5 h-3.5 text-[var(--muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={histSearch}
              onChange={(e) => {
                setHistSearch(e.target.value);
                setHistPage(1);
              }}
              placeholder="Cari tiket, tenant, atau email..."
              className="w-full h-[34px] pl-8 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>
        }
      >
        {(emailHistQ.data?.items?.length ?? 0) === 0 ? (
          <EmptyState
            icon={<CheckCircle2 className="w-6 h-6" />}
            title="Belum ada riwayat kirim email manual"
            description="Setiap pengiriman email manual ke default tenant atau alamat override akan tercatat di sini."
          />
        ) : (
          <div className="space-y-3">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--line)] text-[11px] uppercase tracking-wider text-[var(--muted)]">
                    <th className="py-2.5 pr-3">Waktu</th>
                    <th className="py-2.5 pr-3">Case / Tiket</th>
                    <th className="py-2.5 pr-3">Tenant Tujuan</th>
                    <th className="py-2.5 pr-3">Penerima & Mode</th>
                    <th className="py-2.5 pr-3">Pengirim</th>
                    <th className="py-2.5 pr-3">Status</th>
                    <th className="py-2.5 text-right">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--line)]/60">
                  {emailHistQ.data!.items.map((item) => (
                    <tr key={item.id} className="hover:bg-[var(--surface-2)]/60">
                      <td className="py-2.5 pr-3 font-mono-tabular whitespace-nowrap text-[var(--muted)]">
                        {new Date(item.createdAt).toLocaleString('id-ID')}
                      </td>
                      <td className="py-2.5 pr-3 max-w-[240px]">
                        <div className="font-semibold text-[var(--text)] truncate" title={item.caseName || item.subject}>
                          {item.caseName || item.subject}
                        </div>
                        <div className="text-[11px] font-mono-tabular text-[var(--muted)]">
                          {item.ticketNumber || item.sourceId}
                          {item.irisCaseId ? ` · IRIS ${formatIrisID(item.irisCaseId)}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-[var(--text)]">{item.targetTenant || '-'}</div>
                        {item.caseTenant && item.targetTenant && item.caseTenant.toLowerCase() !== item.targetTenant.toLowerCase() && (
                          <div className="text-[10px] text-[var(--amber)]">Cross-tenant (dari {item.caseTenant})</div>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 max-w-[260px]">
                        <div className="flex flex-wrap items-center gap-1 mb-0.5">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                              item.recipientMode === 'custom_override'
                                ? 'bg-[var(--amber-bg)] text-[var(--amber)]'
                                : 'bg-[var(--green-bg)] text-[var(--green)]'
                            }`}
                          >
                            {item.recipientMode === 'custom_override' ? 'Override' : 'Default'}
                          </span>
                        </div>
                        <div className="font-mono-tabular text-[11px] text-[var(--text-2)] break-all">
                          To: {(item.toEmails || []).join(', ')}
                        </div>
                        {(item.ccEmails?.length ?? 0) > 0 && (
                          <div className="font-mono-tabular text-[11px] text-[var(--muted)] break-all">
                            CC: {item.ccEmails.join(', ')}
                          </div>
                        )}
                        {item.errorMessage && (
                          <div className="text-[11px] text-[var(--rose)] mt-0.5 break-all">{item.errorMessage}</div>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 text-[var(--text-2)] whitespace-nowrap">{item.sentByName || '-'}</td>
                      <td className="py-2.5 pr-3">
                        <StatusPill status={item.status} />
                      </td>
                      <td className="py-2.5 text-right whitespace-nowrap">
                        {item.status === 'failed' ? (
                          <button
                            type="button"
                            disabled={retryMut.isPending}
                            onClick={() => retryMut.mutate(item.id)}
                            className="h-[28px] inline-flex items-center gap-1 px-2.5 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] text-[11px] font-semibold hover:opacity-90 disabled:opacity-50"
                          >
                            <RefreshCw className={`w-3 h-3 ${retryMut.isPending ? 'animate-spin' : ''}`} />
                            Kirim Ulang
                          </button>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[11px] text-[var(--muted)]">
                            <Eye className="w-3 h-3" />
                            Selesai
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <PaginationBar
              total={emailHistQ.data?.total ?? 0}
              page={histPage}
              pageSize={histPageSize}
              onPageChange={setHistPage}
              onPageSizeChange={(n) => {
                setHistPageSize(n);
                setHistPage(1);
              }}
            />
          </div>
        )}
      </SectionCard>

      {selectedCase && (
        <ReportPreviewModal
          open={pdfModalOpen}
          onClose={() => setPdfModalOpen(false)}
          title={selectedCase.caseName}
          pdfUrl={reportPdfUrl(selectedCase.sourceType, selectedCase.sourceId, false)}
          docxUrl={reportDocxUrl(selectedCase.sourceType, selectedCase.sourceId)}
        />
      )}
    </div>
  );
}
