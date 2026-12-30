import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Eye,
  MoreHorizontal,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Send,
  Sparkles,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  cancelRun,
  dismissQueueRun,
  enqueueBatch,
  getCounters,
  getStudioOverview,
  listGPUs,
  listPresets,
  listQueue,
  pauseQueue,
  purgeQueue,
  reserveCounter,
  resumeQueue,
  retryRun,
  setQueueFailsafe,
  type CancelledRunDraft,
  type CounterSnapshot,
  type PipelineRunSummary,
} from '../lib/api';
import {
  createEmptyDraft,
  loadDrafts,
  saveDrafts,
  type IntakeDraftCard,
  type StageOverrideConfig,
} from '../lib/draftsDb';
import { extractIPsFromText } from '../lib/markdown';
import { useI18n } from '../lib/i18n';
import { formatDurationCompact, formatTimestampWIB } from '../lib/timing';
import { formatIrisID, lookupTenantLastTicket, recomputeDraftAutoNumbers } from '../lib/numbering';
import { PurgeConfirmModal } from '../components/ui/PurgeConfirmModal';
import { EmptyState, SectionCard, SeverityBadge, SourceEngineBadge, StatusPill } from '../components/ui/Primitives';

interface QueueViewProps {
  workspace: 'asoc' | 'soc' | 'poc';
  isAdmin: boolean;
  sandboxMode: boolean;
  sseConnected?: boolean;
  onInspectRun: (runId: string) => void;
  onInspectIP: (ip: string) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}

const STEP_ORDER = [
  'intake_queued',
  'parse_alert',
  'enrich_intel',
  'classify_context',
  'iris_create',
  'ai_stage_1',
  'ai_stage_2',
  'ai_stage_3',
  'guardrail_markdown',
];

function stepProgressPct(run: PipelineRunSummary): number {
  if (['completed', 'waiting_approval', 'approved', 'rejected', 'expired', 'delivery_partial_failed'].includes(run.status)) {
    return 100;
  }
  const idx = STEP_ORDER.indexOf(run.currentStep);
  if (idx < 0) return run.status === 'running' ? 35 : 8;
  return Math.min(95, Math.round(((idx + 1) / STEP_ORDER.length) * 100));
}

function summarizeRawAlert(raw: string): { alertCount: number; ips: string[] } {
  const trimmed = raw.trim();
  if (!trimmed) return { alertCount: 0, ips: [] };
  const ips = extractIPsFromText(trimmed).slice(0, 4);
  try {
    const parsed = JSON.parse(trimmed) as { hits?: { hits?: unknown[] } } | unknown[];
    if (Array.isArray(parsed)) return { alertCount: parsed.length, ips };
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.hits?.hits)) {
      return { alertCount: parsed.hits.hits.length, ips };
    }
    return { alertCount: 1, ips };
  } catch {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().startsWith('{')).length;
    return { alertCount: Math.max(1, lines), ips };
  }
}

export function QueueView({
  workspace,
  isAdmin,
  sandboxMode,
  sseConnected = true,
  onInspectRun,
  onInspectIP,
  onToast,
}: QueueViewProps) {
  const { tx, lang, locale } = useI18n();
  const qc = useQueryClient();

  const [selectedGPU, setSelectedGPU] = useState('a30');
  const [batchMode, setBatchMode] = useState<'reporting' | 'repeating'>('reporting');
  const [dryRunOverride, setDryRunOverride] = useState(false);
  const [forceLiveAi, setForceLiveAi] = useState(false);
  const effectiveDryRun = sandboxMode || dryRunOverride;

  const [drafts, setDrafts] = useState<IntakeDraftCard[]>([]);
  const [draftsLoaded, setDraftsLoaded] = useState(false);
  const [collapsedMap, setCollapsedMap] = useState<Record<string, boolean>>({});
  const [menuOpen, setMenuOpen] = useState(false);
  const [purgeOpen, setPurgeOpen] = useState(false);
  const [hideFinishedRuns, setHideFinishedRuns] = useState(true);
  const menuRef = useRef<HTMLDivElement>(null);

  const gpusQ = useQuery({
    queryKey: ['gpus'],
    queryFn: listGPUs,
    staleTime: 15_000,
    refetchInterval: sseConnected ? 60_000 : 10_000,
    refetchIntervalInBackground: false,
  });
  const presetsQ = useQuery({ queryKey: ['presets'], queryFn: listPresets, staleTime: 60_000 });
  const studioQ = useQuery({ queryKey: ['studio-overview'], queryFn: getStudioOverview, staleTime: 60_000 });
  const countersQ = useQuery({
    queryKey: ['counters', workspace],
    queryFn: () => getCounters(workspace) as Promise<CounterSnapshot>,
    staleTime: 15_000,
    refetchInterval: sseConnected ? 60_000 : 15_000,
    refetchIntervalInBackground: false,
  });
  const queueQ = useQuery({
    queryKey: ['queue', workspace],
    queryFn: () => listQueue(workspace),
    refetchInterval: sseConnected ? 60_000 : 6_000,
    refetchIntervalInBackground: false,
  });

  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    return () => window.removeEventListener('mousedown', onDown);
  }, [menuOpen]);

  const tenants = useMemo(() => {
    const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === workspace);
    if (wp) return wp.tenants ?? [];
    return [];
  }, [studioQ.data, workspace]);

  // Ensure selectedGPU matches an active GPU host cleanly
  const activeGPUs = useMemo(() => (gpusQ.data?.items ?? []).filter((g) => g.isActive !== false), [gpusQ.data]);
  useEffect(() => {
    if (activeGPUs.length > 0 && !activeGPUs.some((g) => g.id === selectedGPU)) {
      const def = activeGPUs.find((g) => g.isDefault) ?? activeGPUs[0];
      setSelectedGPU(def.id);
    }
  }, [activeGPUs, selectedGPU]);

  // Resolve the active GPU's configured default preset (QA #3 fix — no A30 leakage to GTX!)
  const activeGPUPreset = useMemo(() => {
    const all = presetsQ.data?.items ?? [];
    const matches = all.filter((p) => p.gpuHostId.toLowerCase() === selectedGPU.toLowerCase());
    return matches.find((p) => p.isDefault) ?? matches[0];
  }, [presetsQ.data, selectedGPU]);

  const resolvedStageModels = useMemo((): Record<'stage1' | 'stage2' | 'stage3', StageOverrideConfig> => {
    const fallback: Record<'stage1' | 'stage2' | 'stage3', StageOverrideConfig> = {
      stage1: { enabled: true, model: '', temperature: 0.15, numCtx: 8192, numPredict: 4096, jsonMode: true, stripThinkTags: true, think: false },
      stage2: { enabled: true, model: '', temperature: 0.3, numCtx: 16384, numPredict: 8192, jsonMode: true, stripThinkTags: true, think: false },
      stage3: { enabled: true, model: '', temperature: 0.2, numCtx: 16384, numPredict: 8192, jsonMode: true, stripThinkTags: true, think: false },
    };
    if (!activeGPUPreset?.stages) return fallback;
    const s = activeGPUPreset.stages;
    const pick = (k: 'stage1' | 'stage2' | 'stage3'): StageOverrideConfig => ({
      enabled: s[k]?.enabled ?? fallback[k].enabled,
      model: s[k]?.model ?? '',
      temperature: s[k]?.temperature ?? fallback[k].temperature,
      numCtx: s[k]?.numCtx ?? fallback[k].numCtx,
      numPredict: s[k]?.numPredict ?? fallback[k].numPredict,
      jsonMode: s[k]?.jsonMode ?? fallback[k].jsonMode,
      stripThinkTags: s[k]?.stripThinkTags ?? fallback[k].stripThinkTags,
      think: s[k]?.think ?? fallback[k].think,
    });
    return {
      stage1: pick('stage1'),
      stage2: pick('stage2'),
      stage3: pick('stage3'),
    };
  }, [activeGPUPreset]);

  useEffect(() => {
    void loadDrafts().then(({ drafts: stored, expiredCount }) => {
      if (stored.length > 0) {
        setDrafts(stored);
      } else {
        setDrafts([createEmptyDraft(workspace, '')]);
      }
      if (expiredCount > 0) {
        onToast('info', tx(`${expiredCount} draft raw log kedaluwarsa (>24 jam) dibersihkan otomatis`, `${expiredCount} expired raw log draft(s) (>24h) cleaned automatically`));
      }
      setDraftsLoaded(true);
    });
  }, []);

  useEffect(() => {
    const onExternalDrafts = (ev: Event) => {
      const detail = (ev as CustomEvent<{ draftId?: string; draftIds?: string[]; mode?: 'reporting' | 'repeating' }>).detail;
      void loadDrafts().then(({ drafts: stored }) => {
        if (stored.length === 0) return;
        setDrafts(stored);
        if (detail?.mode && workspace !== 'soc') {
          setBatchMode(detail.mode);
        }
        if (detail?.draftIds && detail.draftIds.length > 0) {
          const expandSet = new Set(detail.draftIds.slice(0, 3));
          const nextCollapsed: Record<string, boolean> = {};
          for (const d of stored) {
            nextCollapsed[d.id] = !expandSet.has(d.id);
          }
          setCollapsedMap(nextCollapsed);
        } else if (detail?.draftId) {
          const nextCollapsed: Record<string, boolean> = {};
          for (const d of stored) {
            nextCollapsed[d.id] = d.id !== detail.draftId;
          }
          setCollapsedMap(nextCollapsed);
        }
        setDraftsLoaded(true);
      });
    };
    window.addEventListener('diptera:drafts-updated', onExternalDrafts);
    return () => window.removeEventListener('diptera:drafts-updated', onExternalDrafts);
  }, [workspace]);

  useEffect(() => {
    if (!draftsLoaded) return;
    setDrafts((prev) => recomputeDraftAutoNumbers(prev, countersQ.data, workspace, tenants));
  }, [draftsLoaded, countersQ.data, workspace, tenants]);

  useEffect(() => {
    if (draftsLoaded) {
      void saveDrafts(drafts);
    }
  }, [drafts, draftsLoaded]);

  useEffect(() => {
    if (workspace === 'soc') setBatchMode('reporting');
  }, [workspace]);

  const updateDraft = (id: string, patch: Partial<IntakeDraftCard>, recompute = false, skipCardId?: string) => {
    setDrafts((prev) => {
      const updated = prev.map((d) => (d.id === id ? { ...d, ...patch, savedAt: Date.now() } : d));
      return recompute ? recomputeDraftAutoNumbers(updated, countersQ.data, workspace, tenants, skipCardId) : updated;
    });
  };

  const duplicateDraft = (card: IntakeDraftCard) => {
    const clone: IntakeDraftCard = {
      ...card,
      id: `draft_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      ticketNumber: '',
      ticketAuto: true,
      autoNumber: true,
      irisCaseId: '',
      caseIdAuto: false,
      forceManualCaseId: false,
      statusNote: undefined,
      statusType: 'idle',
      savedAt: Date.now(),
    };
    setDrafts((prev) => recomputeDraftAutoNumbers([...prev, clone], countersQ.data, workspace, tenants));
  };

  const defaultRepeatOptionsForMode = (mode: 'reporting' | 'repeating'): IntakeDraftCard['repeatOptions'] => {
    if (mode === 'repeating') {
      return {
        preset: 'update_iris_existing',
        createIrisCase: false,
        updateIrisSummary: true,
        requireApproval: true,
        sendEmailPdf: true,
        uploadGdoc: true,
        appendSheet: true,
      };
    }
    return {
      createIrisCase: true,
      updateIrisSummary: true,
      requireApproval: true,
      sendEmailPdf: true,
      uploadGdoc: workspace !== 'soc',
      appendSheet: workspace !== 'soc',
    };
  };

  const switchGlobalMode = (nextMode: 'reporting' | 'repeating') => {
    setBatchMode(nextMode);
    setDrafts((prev) =>
      recomputeDraftAutoNumbers(
        prev.map((d) => ({
          ...d,
          mode: nextMode,
          ticketAuto: nextMode === 'reporting',
          forceManualCaseId: nextMode === 'repeating' ? true : d.forceManualCaseId,
          repeatOptions: defaultRepeatOptionsForMode(nextMode),
          savedAt: Date.now(),
        })),
        countersQ.data,
        workspace,
        tenants,
      ),
    );
  };

  const applyRepeatPreset = (id: string, preset: 'markdown_only' | 'reupload_gdoc_sheets' | 'update_iris_existing') => {
    const map: Record<string, IntakeDraftCard['repeatOptions']> = {
      markdown_only: {
        preset: 'markdown_only',
        createIrisCase: false,
        updateIrisSummary: false,
        requireApproval: false,
        sendEmailPdf: false,
        uploadGdoc: false,
        appendSheet: false,
      },
      reupload_gdoc_sheets: {
        preset: 'reupload_gdoc_sheets',
        createIrisCase: false,
        updateIrisSummary: false,
        requireApproval: false,
        sendEmailPdf: false,
        uploadGdoc: true,
        appendSheet: true,
      },
      update_iris_existing: {
        preset: 'update_iris_existing',
        createIrisCase: false,
        updateIrisSummary: true,
        requireApproval: true,
        sendEmailPdf: true,
        uploadGdoc: true,
        appendSheet: true,
      },
    };
    updateDraft(id, { repeatOptions: map[preset] });
  };

  const readyDraftsCount = drafts.filter((d) => d.rawAlert.trim().length > 0 && d.tenant.trim().length > 0).length;

  const validateAndEnqueue = (cards: IntakeDraftCard[]) => {
    const readyCards = cards.filter((d) => d.rawAlert.trim().length > 0 && d.tenant.trim().length > 0);
    for (const c of readyCards) {
      const effectiveMode = workspace === 'soc' ? 'reporting' : c.mode;
      if (
        effectiveMode === 'repeating' &&
        !c.repeatOptions.createIrisCase &&
        c.repeatOptions.updateIrisSummary &&
        !c.irisCaseId.trim()
      ) {
        onToast('error', tx(`Mode Repeating (${c.tenant || 'draft'}) wajib mengisi IRIS Case ID existing untuk memperbarui case`, `Repeating mode (${c.tenant || 'draft'}) requires an existing IRIS Case ID to update the case`));
        return;
      }
    }
    enqueueMut.mutate(cards);
  };

  const enqueueMut = useMutation({
    mutationFn: async (cards: IntakeDraftCard[]) =>
      enqueueBatch({
        workspace,
        gpuProfile: selectedGPU,
        autoNumber: true,
        isDryRun: effectiveDryRun,
        jobs: cards.map((c) => {
          const jobMode = workspace === 'soc' ? 'reporting' : c.mode;
          return {
            id: c.id,
            workspace,
            mode: jobMode,
            gpuProfile: selectedGPU,
            tenant: c.tenant,
            ticketNumber: c.ticketNumber,
            irisCaseId: c.irisCaseId,
            rawAlert: c.rawAlert,
            autoNumber: c.autoNumber,
            isDryRun: effectiveDryRun,
            forceDuplicate: jobMode === 'repeating' ? true : Boolean(c.forceDuplicate),
            repeatOptions: c.repeatOptions,
            stageModels: {
              ...resolvedStageModels,
              forceLiveAi: effectiveDryRun && forceLiveAi,
            },
          };
        }),
      }),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['counters'] });

      const outcomeById = new Map(res.items.map((it) => [it.clientId, it]));
      setDrafts((prev) => {
        const remaining: IntakeDraftCard[] = [];
        for (const card of prev) {
          const out = outcomeById.get(card.id);
          if (!out) {
            remaining.push(card);
            continue;
          }
          if (out.status === 'queued') continue;
          if (out.status === 'duplicate_warning') {
            remaining.push({
              ...card,
              statusType: 'duplicate_warning',
              statusNote: tx(
                `Alert duplikat dari ${out.duplicateCreatedBy || 'analis lain'} (${out.duplicateRunId}). Centang "Paksa Kirim" bila perlu.`,
                `Duplicate alert from ${out.duplicateCreatedBy || 'another analyst'} (${out.duplicateRunId}). Check "Force Send" if needed.`,
              ),
            });
          } else if (out.status === 'skipped') {
            remaining.push({ ...card, statusType: 'skipped', statusNote: out.reason || tx('Draft kosong dilewati', 'Empty draft skipped') });
          } else if (out.status === 'error') {
            remaining.push({ ...card, statusType: 'error', statusNote: out.error || tx('Gagal enqueue', 'Failed to enqueue') });
          } else {
            remaining.push(card);
          }
        }
        if (remaining.length === 0) {
          remaining.push(createEmptyDraft(workspace, ''));
        }
        return recomputeDraftAutoNumbers(remaining, countersQ.data, workspace, tenants);
      });

      onToast(
        res.failedCount > 0 || res.duplicateCount > 0 ? 'info' : 'success',
        tx(
          `Terkirim ${res.enqueuedCount} · Dilewati ${res.skippedCount} · Duplikat ${res.duplicateCount} · Error ${res.failedCount}`,
          `Sent ${res.enqueuedCount} · Skipped ${res.skippedCount} · Duplicate ${res.duplicateCount} · Error ${res.failedCount}`,
        ),
      );
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Batch enqueue gagal', 'Batch enqueue failed')),
  });

  const restoreCancelledDraftToForm = (d: CancelledRunDraft) => {
    const rawTenant = (d.tenant || '').trim();
    const matchedTenant = tenants.find(
      (t) =>
        t.key.toLowerCase() === rawTenant.toLowerCase() ||
        t.label.toLowerCase() === rawTenant.toLowerCase(),
    );
    const resolvedTenant = matchedTenant?.key ?? rawTenant;
    const normalizedMode: 'reporting' | 'repeating' =
      workspace === 'soc' ? 'reporting' : d.mode === 'repeating' ? 'repeating' : 'reporting';

    const baseDraft = createEmptyDraft(workspace, resolvedTenant);
    const rawRep = d.repeatOptions ?? {};
    const repOpt: IntakeDraftCard['repeatOptions'] = {
      ...baseDraft.repeatOptions,
      ...(typeof rawRep.preset === 'string' && rawRep.preset ? { preset: rawRep.preset } : {}),
      createIrisCase:
        typeof rawRep.createIrisCase === 'boolean' ? rawRep.createIrisCase : baseDraft.repeatOptions.createIrisCase,
      updateIrisSummary:
        typeof rawRep.updateIrisSummary === 'boolean'
          ? rawRep.updateIrisSummary
          : baseDraft.repeatOptions.updateIrisSummary,
      requireApproval:
        typeof rawRep.requireApproval === 'boolean'
          ? rawRep.requireApproval
          : baseDraft.repeatOptions.requireApproval,
      sendEmailPdf:
        typeof rawRep.sendEmailPdf === 'boolean' ? rawRep.sendEmailPdf : baseDraft.repeatOptions.sendEmailPdf,
      uploadGdoc: typeof rawRep.uploadGdoc === 'boolean' ? rawRep.uploadGdoc : baseDraft.repeatOptions.uploadGdoc,
      appendSheet: typeof rawRep.appendSheet === 'boolean' ? rawRep.appendSheet : baseDraft.repeatOptions.appendSheet,
    };

    const ticket = (d.ticketNumber || '').trim();
    const irisId = (d.irisCaseId || '').trim();
    const restoredCard: IntakeDraftCard = {
      ...baseDraft,
      workspace,
      mode: normalizedMode,
      tenant: resolvedTenant,
      ticketNumber: ticket,
      ticketAuto: !ticket,
      autoNumber: !ticket,
      irisCaseId: irisId,
      caseIdAuto: false,
      forceManualCaseId: Boolean(irisId),
      rawAlert: d.rawAlert || '',
      repeatOptions: repOpt,
      statusType: 'idle',
      statusNote: tx(
        'Dikembalikan dari antrean yang dibatalkan — perbaiki lalu kirim ulang.',
        'Restored from cancelled queue item — edit and resubmit.',
      ),
      savedAt: Date.now(),
    };

    setDrafts((prev) => {
      const isSingleBlank =
        prev.length === 1 &&
        !prev[0].tenant.trim() &&
        !prev[0].rawAlert.trim() &&
        !prev[0].ticketNumber.trim() &&
        !prev[0].irisCaseId.trim();
      const next = isSingleBlank ? [restoredCard] : [...prev, restoredCard];
      return recomputeDraftAutoNumbers(next, countersQ.data, workspace, tenants);
    });
    setCollapsedMap((prev) => ({ ...prev, [restoredCard.id]: false }));
    if (workspace !== 'soc' && normalizedMode !== batchMode) {
      setBatchMode(normalizedMode);
    }
    if (d.gpuHostId && activeGPUs.some((g) => g.id.toLowerCase() === d.gpuHostId.toLowerCase())) {
      const matchGpu = activeGPUs.find((g) => g.id.toLowerCase() === d.gpuHostId.toLowerCase());
      if (matchGpu) setSelectedGPU(matchGpu.id);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const cancelMut = useMutation({
    mutationFn: cancelRun,
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['queue'] });
      if (res?.draft) {
        restoreCancelledDraftToForm(res.draft);
        onToast('info', tx('Job dibatalkan — alert, tiket, tenant & IRIS dikembalikan ke form untuk diperbaiki.', 'Job cancelled — alert, ticket, tenant & IRIS restored to the form for editing.'));
      } else {
        onToast('info', tx('Eksekusi job dihentikan', 'Job execution stopped'));
      }
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal membatalkan job', 'Failed to cancel job')),
  });

  const dismissMut = useMutation({
    mutationFn: dismissQueueRun,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['queue'] });
      onToast('success', tx('Job dihilangkan dari Antrean Server (data riwayat & DFIR-IRIS tetap tersimpan)', 'Job dismissed from Server Queue (history & DFIR-IRIS preserved)'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal menghilangkan job dari antrean', 'Failed to dismiss job from queue')),
  });

  const retryMut = useMutation({
    mutationFn: retryRun,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['run-detail'] });
      onToast('success', tx('Job dimasukkan ulang ke antrean', 'Job re-queued'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal retry job', 'Failed to retry job')),
  });

  const resumeMut = useMutation({
    mutationFn: resumeQueue,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['run-detail'] });
      onToast('success', tx('Antrean dilanjutkan kembali', 'Queue resumed'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal melanjutkan antrean', 'Failed to resume queue')),
  });

  const retryAndResumeMut = useMutation({
    mutationFn: async (id: string) => {
      await retryRun(id);
      return resumeQueue();
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['run-detail'] });
      onToast('success', tx('Job diulang & antrean dilanjutkan', 'Job retried & queue resumed'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal mengulang & melanjutkan antrean', 'Failed to retry & resume queue')),
  });

  const pauseMut = useMutation({
    mutationFn: () => pauseQueue(tx('Dijeda manual dari antrean', 'Manually paused from queue')),
    onSuccess: () => {
      setMenuOpen(false);
      void qc.invalidateQueries({ queryKey: ['queue'] });
      onToast('info', tx('Antrean dijeda manual — job queued berikutnya ditahan', 'Queue paused manually — subsequent queued jobs are held'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal menjeda antrean', 'Failed to pause queue')),
  });

  const failsafeMut = useMutation({
    mutationFn: (enabled: boolean) => setQueueFailsafe(enabled),
    onSuccess: (r) => {
      setMenuOpen(false);
      void qc.invalidateQueries({ queryKey: ['queue'] });
      onToast('info', r.failsafe.haltOnFailure ? tx('Failsafe auto-halt diaktifkan', 'Failsafe auto-halt enabled') : tx('Failsafe auto-halt dinonaktifkan', 'Failsafe auto-halt disabled'));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Gagal mengubah pengaturan failsafe', 'Failed to update failsafe setting')),
  });

  const purgeMut = useMutation({
    mutationFn: (phrase: string) => purgeQueue('all', phrase),
    onSuccess: (r) => {
      setPurgeOpen(false);
      void qc.invalidateQueries({ queryKey: ['queue'] });
      onToast('success', tx(`Purge berhasil (${r.deleted} antrean dihapus)`, `Purge completed (${r.deleted} queue items removed)`));
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : tx('Purge gagal', 'Purge failed')),
  });

  const handleReserveTicket = async (draft: IntakeDraftCard) => {
    if (!draft.tenant.trim()) {
      onToast('info', tx('Pilih tenant terlebih dahulu sebelum Auto-Reserve nomor tiket', 'Select a tenant first before Auto-Reserving a ticket number'));
      return;
    }
    try {
      const r = await reserveCounter(workspace, draft.tenant, false);
      const nextTicket = r.reservedTicket || draft.ticketNumber;
      const nextCaseId = r.reservedCaseId || draft.irisCaseId;
      updateDraft(
        draft.id,
        {
          ticketNumber: nextTicket,
          ticketAuto: false,
          irisCaseId: nextCaseId,
          caseIdAuto: false,
          autoNumber: false,
        },
        true,
        draft.id,
      );
      void qc.invalidateQueries({ queryKey: ['counters'] });
      onToast('success', tx(`Nomor tiket dipesan: ${nextTicket}`, `Ticket number reserved: ${nextTicket}`));
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : tx('Gagal reserve nomor tiket', 'Failed to reserve ticket number'));
    }
  };

  const runs = queueQ.data?.items ?? [];
  const failsafe = queueQ.data?.failsafe;
  const wsRuns = runs.filter((r) => r.workspace === workspace);
  const doneCount = wsRuns.filter((r) => ['completed', 'waiting_approval', 'approved'].includes(r.status)).length;
  const procCount = wsRuns.filter((r) => ['running', 'delivering'].includes(r.status)).length;
  const queuedCount = wsRuns.filter((r) => r.status === 'queued').length;
  const totalQueuedAll = runs.filter((r) => r.status === 'queued').length;

  const finishedRunCount = runs.filter((r) =>
    ['completed', 'waiting_approval', 'approved', 'rejected', 'cancelled', 'deleted'].includes(r.status),
  ).length;
  const visibleRuns = hideFinishedRuns
    ? runs.filter((r) => !['completed', 'waiting_approval', 'approved', 'rejected', 'cancelled', 'deleted'].includes(r.status))
    : runs;

  const allCollapsed = drafts.length > 0 && drafts.every((d) => collapsedMap[d.id]);
  const toggleCollapseAll = () => {
    const nextState = !allCollapsed;
    const next: Record<string, boolean> = {};
    for (const d of drafts) next[d.id] = nextState;
    setCollapsedMap(next);
    setMenuOpen(false);
  };

  const counters = countersQ.data;

  return (
    <div className="space-y-4">
      {/* Clean Header + Compact KPI Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">{tx('Antrian', 'Queue')}</h1>

        <div className="inline-flex items-center rounded-xl border border-[var(--line)] bg-[var(--surface)] divide-x divide-[var(--line)] shadow-xs">
          <div className="px-3.5 py-1.5 text-xs">
            <span className="font-mono-tabular font-bold text-[var(--text)] mr-1.5">{doneCount}</span>
            <span className="text-[var(--muted)]">{tx('Selesai', 'Done')}</span>
          </div>
          <div className="px-3.5 py-1.5 text-xs bg-[var(--ws-accent-soft)]">
            <span className="font-mono-tabular font-bold text-[var(--ws-accent-text)] mr-1.5">{procCount}</span>
            <span className="text-[var(--ws-accent-text)] font-medium">{tx('Proses', 'Active')}</span>
          </div>
          <div className="px-3.5 py-1.5 text-xs">
            <span className="font-mono-tabular font-bold text-[var(--text)] mr-1.5">{queuedCount}</span>
            <span className="text-[var(--muted)]">{tx('Antre', 'Queued')}</span>
          </div>
        </div>
      </div>

      {/* Symmetric Single-Row Toolbar (No model clutter in front) */}
      <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-2.5 shadow-[var(--shadow)] flex flex-wrap items-center justify-between gap-2.5">
        {/* Left group */}
        <div className="flex flex-wrap items-center gap-2">
          {workspace !== 'soc' && (
            <div
              role="group"
              aria-label="Mode Pipeline"
              className="inline-flex p-0.5 gap-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)]"
            >
              {(['reporting', 'repeating'] as const).map((m) => {
                const active = batchMode === m;
                const activeCls =
                  m === 'repeating'
                    ? 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)] shadow-xs'
                    : 'bg-[var(--sky-pill-bg)] text-[var(--sky-pill-ink)] border-[var(--sky-pill-line)] shadow-xs';
                return (
                  <button
                    key={m}
                    type="button"
                    aria-pressed={active}
                    onClick={() => switchGlobalMode(m)}
                    className={`h-[34px] px-3 rounded-md border text-xs font-semibold transition-colors ${
                      active
                        ? activeCls
                        : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
                    }`}
                  >
                    {m === 'reporting' ? 'Reporting' : 'Repeating'}
                  </button>
                );
              })}
            </div>
          )}

          <div
            role="group"
            aria-label={tx('Pilih Node GPU', 'Select GPU Node')}
            className="inline-flex p-0.5 gap-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)]"
            title={activeGPUPreset ? `${tx('Preset aktif', 'Active preset')}: ${activeGPUPreset.name}` : tx('Pilih node GPU', 'Select GPU node')}
          >
            {activeGPUs.map((g, idx) => {
              const active = selectedGPU === g.id;
              const isSecondary = g.id.toLowerCase().includes('gtx') || idx > 0;
              const activeCls = isSecondary
                ? 'bg-[var(--violet-bg)] text-[var(--violet)] border-[var(--violet-line)] shadow-xs'
                : 'bg-[var(--sky-pill-bg)] text-[var(--sky-pill-ink)] border-[var(--sky-pill-line)] shadow-xs';
              return (
                <button
                  key={g.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setSelectedGPU(g.id)}
                  className={`h-[34px] px-3 rounded-md border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors ${
                    active
                      ? activeCls
                      : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
                  }`}
                >
                  <Cpu className="w-3.5 h-3.5" />
                  <span>{g.id.toUpperCase()}</span>
                </button>
              );
            })}
          </div>

          <div
            role="group"
            aria-label={tx('Mode Eksekusi', 'Execution Mode')}
            className="inline-flex p-0.5 gap-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)]"
          >
            <button
              type="button"
              aria-pressed={!effectiveDryRun}
              disabled={sandboxMode}
              onClick={() => {
                setDryRunOverride(false);
                setForceLiveAi(false);
              }}
              className={`h-[34px] px-3 rounded-md border text-xs font-semibold transition-colors disabled:opacity-45 ${
                !effectiveDryRun
                  ? 'bg-[var(--green-bg)] text-[var(--green)] border-[var(--green-line)] shadow-xs'
                  : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
              }`}
            >
              Live
            </button>
            <button
              type="button"
              aria-pressed={effectiveDryRun}
              onClick={() => setDryRunOverride(true)}
              className={`h-[34px] px-3 rounded-md border text-xs font-semibold transition-colors ${
                effectiveDryRun
                  ? 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)] shadow-xs'
                  : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
              }`}
            >
              Dry Run
            </button>
          </div>

          {effectiveDryRun && (
            <label className="h-[36px] inline-flex items-center gap-1.5 px-2.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] text-xs text-[var(--text-2)] cursor-pointer">
              <input type="checkbox" checked={forceLiveAi} onChange={(e) => setForceLiveAi(e.target.checked)} />
              <span>{tx('Uji AI', 'Test AI')}</span>
            </label>
          )}
        </div>

        {/* Right group */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              const card = createEmptyDraft(workspace, '');
              const nextMode = workspace === 'soc' ? 'reporting' : batchMode;
              card.mode = nextMode;
              card.ticketAuto = nextMode === 'reporting';
              card.forceManualCaseId = nextMode === 'repeating';
              card.repeatOptions = defaultRepeatOptionsForMode(nextMode);
              setDrafts((prev) => recomputeDraftAutoNumbers([...prev, card], countersQ.data, workspace, tenants));
            }}
            className="h-[38px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)]"
          >
            <Plus className="w-3.5 h-3.5" />
            {tx('Tambah Form', 'Add Form')}
          </button>

          <button
            type="button"
            disabled={readyDraftsCount === 0 || enqueueMut.isPending}
            onClick={() => validateAndEnqueue(drafts)}
            className={`h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg text-xs font-semibold disabled:opacity-50 ${
              effectiveDryRun
                ? 'bg-[var(--amber)] text-white hover:opacity-90'
                : 'bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)]'
            }`}
          >
            <Send className="w-3.5 h-3.5" />
            {enqueueMut.isPending ? tx('Mengirim...', 'Sending...') : tx(`Kirim Semua (${readyDraftsCount})`, `Send All (${readyDraftsCount})`)}
          </button>

          <div ref={menuRef} className="relative">
            <button
              type="button"
              onClick={() => setMenuOpen((v) => !v)}
              aria-label={tx('Menu opsi antrian', 'Queue options menu')}
              className="h-[38px] w-[38px] inline-flex items-center justify-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]"
            >
              <MoreHorizontal className="w-4 h-4" />
            </button>
            {menuOpen && (
              <div className="absolute right-0 mt-1.5 z-40 w-52 rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] shadow-xl p-1.5 space-y-1">
                <button
                  type="button"
                  onClick={toggleCollapseAll}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                >
                  {allCollapsed ? tx('Buka Semua Form', 'Expand All Forms') : tx('Tutup Semua Form', 'Collapse All Forms')}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setHideFinishedRuns((v) => !v);
                    setMenuOpen(false);
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                >
                  {hideFinishedRuns ? tx('Tampilkan Antrean Selesai', 'Show Finished Queue') : tx('Sembunyikan Antrean Selesai', 'Hide Finished Queue')}
                </button>
                <button
                  type="button"
                  onClick={() => (failsafe?.halted ? resumeMut.mutate() : pauseMut.mutate())}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                >
                  {failsafe?.halted ? tx('Lanjutkan Antrian (Resume)', 'Resume Queue') : tx('Pause Antrian Manual', 'Pause Queue Manually')}
                </button>
                <button
                  type="button"
                  onClick={() => failsafeMut.mutate(!(failsafe?.haltOnFailure ?? true))}
                  className="w-full text-left px-3 py-2 rounded-lg text-xs text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                >
                  {(failsafe?.haltOnFailure ?? true) ? tx('Failsafe Auto-Halt: Aktif', 'Failsafe Auto-Halt: On') : tx('Failsafe Auto-Halt: Nonaktif', 'Failsafe Auto-Halt: Off')}
                </button>
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      setPurgeOpen(true);
                    }}
                    className="w-full text-left px-3 py-2 rounded-lg text-xs font-semibold text-[var(--rose)] hover:bg-[var(--rose-bg)]"
                  >
                    {tx('Purge Antrian (3FA)', 'Purge Queue (3FA)')}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Shared Reference Bar */}
      <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="font-mono-tabular font-semibold px-2.5 py-1 rounded-lg bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]">
            IRIS {workspace.toUpperCase()} {formatIrisID(counters?.lastIrisCaseId)}
          </span>
          <span className="text-[var(--line-strong)]">|</span>
          {tenants.length === 0 ? (
            <span className="text-[var(--muted)]">
              {tx(
                `Belum ada tenant ${workspace.toUpperCase()} — tambahkan di Pengaturan → Tenant & Counter`,
                `No ${workspace.toUpperCase()} tenants yet — add them in Settings → Tenant & Counter`,
              )}
            </span>
          ) : (
            tenants.map((t) => {
              const latestTkt = lookupTenantLastTicket(counters?.ticketsByTenant, t.key, t.label);
              return (
                <span
                  key={t.key}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] font-mono-tabular"
                >
                  <span className="text-[var(--muted)]">{t.label}</span>
                  <strong className="text-[var(--text)]">{latestTkt || '-'}</strong>
                </span>
              );
            })
          )}
        </div>
        <button
          type="button"
          onClick={() => void countersQ.refetch()}
          aria-label={tx('Sinkronisasi counter', 'Sync counters')}
          title={tx('Refresh counter bersama', 'Refresh shared counters')}
          className="p-1.5 rounded-lg border border-[var(--line)] hover:bg-[var(--surface-hover)] text-[var(--muted)] hover:text-[var(--text)]"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${countersQ.isFetching ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Collapsible Draft Form Cards */}
      <div className="space-y-3">
        {drafts.map((card, idx) => {
          const isCollapsed = Boolean(collapsedMap[card.id]);
          const tenantLabel = tenants.find((t) => t.key === card.tenant)?.label || card.tenant || tx('Belum pilih tenant', 'No tenant selected');
          const summary = summarizeRawAlert(card.rawAlert);
          const effectiveMode = workspace === 'soc' ? 'reporting' : card.mode;
          const isRepeating = effectiveMode === 'repeating';
          const repeatOpts = card.repeatOptions;
          const needsExistingIris =
            isRepeating &&
            !repeatOpts.createIrisCase &&
            (repeatOpts.updateIrisSummary || repeatOpts.uploadGdoc || repeatOpts.appendSheet || repeatOpts.requireApproval);
          const markdownOnlyRepeat = isRepeating && !repeatOpts.createIrisCase && !needsExistingIris;
          const showAutoCaseBox =
            !card.forceManualCaseId && (!isRepeating || repeatOpts.createIrisCase || markdownOnlyRepeat);
          const canSendCard = card.rawAlert.trim().length > 0 && card.tenant.trim().length > 0;

          return (
            <div
              key={card.id}
              className={`rounded-xl border shadow-[var(--shadow)] overflow-hidden transition-colors ${
                isRepeating
                  ? 'border-[var(--amber-line)] bg-[var(--surface)] ring-1 ring-[var(--amber-line)]/50'
                  : 'border-[var(--line)] bg-[var(--surface)]'
              }`}
            >
              <div
                className={`px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 ${
                  isRepeating ? 'border-[var(--amber-line)] bg-[var(--amber-bg)]' : 'border-[var(--line)] bg-[var(--surface-2)]'
                }`}
              >
                <button
                  type="button"
                  onClick={() => setCollapsedMap((p) => ({ ...p, [card.id]: !p[card.id] }))}
                  className="flex flex-wrap items-center gap-2 text-left min-w-0"
                >
                  {isCollapsed ? (
                    <ChevronDown className="w-4 h-4 text-[var(--muted)] shrink-0" />
                  ) : (
                    <ChevronUp className="w-4 h-4 text-[var(--muted)] shrink-0" />
                  )}
                  <span className="font-mono-tabular text-xs font-bold px-2 py-0.5 rounded bg-[var(--control)] text-[var(--text-2)]">
                    Form #{idx + 1}
                  </span>
                  {isRepeating && (
                    <span className="font-mono-tabular text-[10px] font-bold uppercase tracking-wide px-2 py-0.5 rounded-full border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]">
                      REPEATING
                    </span>
                  )}
                  <span className="text-xs font-semibold text-[var(--text)]">{tenantLabel}</span>
                  {card.ticketNumber && (
                    <span className="font-mono-tabular text-xs text-[var(--ws-accent-text)]">{card.ticketNumber}</span>
                  )}
                  {summary.alertCount > 0 && (
                    <span className="text-xs font-mono-tabular px-2 py-0.5 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]">
                      {summary.alertCount} alert
                    </span>
                  )}
                </button>

                <div className="flex items-center gap-2">
                  {workspace !== 'soc' && (
                    <div className="inline-flex rounded-lg border border-[var(--line)] bg-[var(--surface)] p-0.5 text-xs">
                      {(['reporting', 'repeating'] as const).map((m) => (
                        <button
                          key={m}
                          type="button"
                          onClick={() =>
                            updateDraft(
                              card.id,
                              {
                                mode: m,
                                ticketAuto: m === 'reporting',
                                forceManualCaseId: m === 'repeating',
                                repeatOptions: defaultRepeatOptionsForMode(m),
                                ...(m === 'repeating' && card.statusType === 'duplicate_warning'
                                  ? { statusType: 'idle', statusNote: '', forceDuplicate: false }
                                  : {}),
                              },
                              true,
                            )
                          }
                          className={`px-2.5 py-0.5 rounded-md font-semibold border transition-colors ${
                            card.mode === m
                              ? m === 'repeating'
                                ? 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]'
                                : 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]'
                              : 'border-transparent text-[var(--muted)]'
                          }`}
                        >
                          {m === 'reporting' ? 'Reporting' : 'Repeating'}
                        </button>
                      ))}
                    </div>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      setDrafts((prev) =>
                        recomputeDraftAutoNumbers(
                          prev.length > 1 ? prev.filter((x) => x.id !== card.id) : [createEmptyDraft(workspace, '')],
                          countersQ.data,
                          workspace,
                          tenants,
                        ),
                      )
                    }
                    aria-label={tx('Hapus form', 'Remove form')}
                    className="p-1.5 rounded-lg text-[var(--muted)] hover:text-[var(--rose)] hover:bg-[var(--rose-bg)]"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              {!isCollapsed && (
                <div className="p-4 space-y-3">
                  {card.statusNote && (
                    <div className="rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] px-3 py-2 text-xs text-[var(--amber)] flex flex-wrap items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        {card.statusNote}
                      </span>
                      {card.statusType === 'duplicate_warning' && !isRepeating && (
                        <label className="inline-flex items-center gap-1.5 font-semibold cursor-pointer">
                          <input
                            type="checkbox"
                            checked={Boolean(card.forceDuplicate)}
                            onChange={(e) => updateDraft(card.id, { forceDuplicate: e.target.checked })}
                          />
                          {tx('Paksa Kirim', 'Force Send')}
                        </label>
                      )}
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-start">
                    <div className="space-y-1">
                      <div className="h-5 flex items-center justify-between">
                        <label htmlFor={`tenant-${card.id}`} className="text-xs font-semibold text-[var(--text-2)]">
                          Tenant <span className="text-[var(--rose)]">*</span>
                        </label>
                      </div>
                      <select
                        id={`tenant-${card.id}`}
                        value={card.tenant}
                        onChange={(e) =>
                          updateDraft(
                            card.id,
                            {
                              tenant: e.target.value,
                              ticketAuto: effectiveMode === 'reporting',
                              autoNumber: effectiveMode === 'reporting',
                            },
                            true,
                          )
                        }
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                      >
                        <option value="">{tx('— Pilih tenant —', '— Select tenant —')}</option>
                        {tenants.map((t) => (
                          <option key={t.key} value={t.key}>
                            {t.label}
                          </option>
                        ))}
                      </select>
                      <div className="text-xs text-[var(--muted)] min-h-[16px]">
                        {tenants.length === 0
                          ? tx(
                              `Belum ada tenant ${workspace.toUpperCase()} — tambahkan di Pengaturan → Tenant & Counter (tab ${workspace.toUpperCase()})`,
                              `No ${workspace.toUpperCase()} tenants yet — add in Settings → Tenant & Counter (${workspace.toUpperCase()} tab)`,
                            )
                          : card.tenant
                            ? tx(
                                `Riwayat terakhir: ${lookupTenantLastTicket(counters?.ticketsByTenant, card.tenant, tenantLabel) || 'belum ada'}`,
                                `Last ticket: ${lookupTenantLastTicket(counters?.ticketsByTenant, card.tenant, tenantLabel) || 'none'}`,
                              )
                            : tx('Pilih tenant untuk mengisi tiket otomatis', 'Select a tenant to auto-fill ticket number')}
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="h-5 flex items-center justify-between">
                        <label htmlFor={`ticket-${card.id}`} className="text-xs font-semibold text-[var(--text-2)]">
                          {tx('Nomor Tiket', 'Ticket Number')} <span className="text-[var(--rose)]">*</span>
                        </label>
                        <button
                          type="button"
                          onClick={() => void handleReserveTicket(card)}
                          className="text-xs font-medium text-[var(--ws-accent-text)] hover:underline"
                        >
                          Auto-Reserve
                        </button>
                      </div>
                      <input
                        id={`ticket-${card.id}`}
                        type="text"
                        value={card.ticketNumber}
                        onChange={(e) =>
                          updateDraft(
                            card.id,
                            { ticketNumber: e.target.value, ticketAuto: false, autoNumber: false },
                            true,
                            card.id,
                          )
                        }
                        placeholder={isRepeating ? tx('Tiket existing (opsional)...', 'Existing ticket (optional)...') : tx('Pilih tenant dahulu...', 'Select a tenant first...')}
                        className={`w-full h-[38px] px-3 rounded-lg border font-mono-tabular text-xs text-[var(--text)] ${
                          card.ticketAuto && card.ticketNumber && effectiveMode === 'reporting'
                            ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] font-semibold'
                            : 'border-[var(--line-strong)] bg-[var(--surface-2)]'
                        }`}
                      />
                      <div className="text-xs text-[var(--muted)] min-h-[16px]">
                        {effectiveMode === 'reporting' && card.ticketAuto && card.ticketNumber
                          ? tx(`Otomatis lanjutan antrean (${tenantLabel}) — bisa diubah`, `Auto-incremented (${tenantLabel}) — editable`)
                          : isRepeating
                            ? tx('Mode Repeating tidak auto-increment tiket baru', 'Repeating mode does not auto-increment tickets')
                            : ''}
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="h-5 flex items-center justify-between">
                        <label htmlFor={`case-${card.id}`} className="text-xs font-semibold text-[var(--text-2)]">
                          {`IRIS ${workspace.toUpperCase()} Case ID`}
                          {!showAutoCaseBox && <span className="text-[var(--rose)]"> *</span>}
                        </label>
                        {card.forceManualCaseId && (
                          <button
                            type="button"
                            onClick={() => updateDraft(card.id, { forceManualCaseId: false, irisCaseId: '' })}
                            className="text-xs font-medium text-[var(--ws-accent-text)] hover:underline"
                          >
                            {tx('Kembali otomatis', 'Use automatic')}
                          </button>
                        )}
                      </div>

                      {showAutoCaseBox ? (
                        <div className="w-full h-[38px] px-3 rounded-lg border border-dashed border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] flex items-center justify-between gap-2 text-xs text-[var(--ws-accent-text)]">
                          <span className="inline-flex items-center gap-1.5 font-medium truncate">
                            <Sparkles className="w-3.5 h-3.5 shrink-0" />
                            {markdownOnlyRepeat ? tx('Tidak diperlukan (Markdown saja)', 'Not required (Markdown only)') : tx(`Otomatis dari IRIS ${workspace.toUpperCase()}`, `Auto from IRIS ${workspace.toUpperCase()}`)}
                          </span>
                          <button
                            type="button"
                            onClick={() => updateDraft(card.id, { forceManualCaseId: true })}
                            className="text-xs font-semibold underline shrink-0"
                          >
                            {tx('Isi manual', 'Enter manually')}
                          </button>
                        </div>
                      ) : (
                        <input
                          id={`case-${card.id}`}
                          type="text"
                          value={card.irisCaseId}
                          onChange={(e) =>
                            updateDraft(card.id, { irisCaseId: e.target.value, caseIdAuto: false }, false, card.id)
                          }
                          placeholder={workspace === 'soc' ? tx('Contoh: 1042', 'e.g. 1042') : tx('Contoh: 2912', 'e.g. 2912')}
                          className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-xs text-[var(--text)]"
                        />
                      )}

                      <div className="text-xs text-[var(--muted)] min-h-[16px]">
                        {needsExistingIris
                          ? tx('Wajib isi Case ID IRIS existing untuk target repeating', 'Existing IRIS Case ID required for repeating target')
                          : markdownOnlyRepeat
                            ? tx('Tidak membuat/mengubah case di IRIS', 'Does not create/modify IRIS cases')
                            : ''}
                      </div>
                    </div>
                  </div>

                  {workspace !== 'soc' && card.mode === 'repeating' && (
                    <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-semibold text-[var(--text-2)]">{tx('Preset Repeating:', 'Repeating Preset:')}</span>
                        <button
                          type="button"
                          onClick={() => applyRepeatPreset(card.id, 'markdown_only')}
                          className="px-2.5 py-1 rounded border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)]"
                        >
                          {tx('Markdown Saja', 'Markdown Only')}
                        </button>
                        <button
                          type="button"
                          onClick={() => applyRepeatPreset(card.id, 'reupload_gdoc_sheets')}
                          className="px-2.5 py-1 rounded border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)]"
                        >
                          {tx('Re-upload GDoc & Sheets', 'Re-upload GDoc & Sheets')}
                        </button>
                        <button
                          type="button"
                          onClick={() => applyRepeatPreset(card.id, 'update_iris_existing')}
                          className="px-2.5 py-1 rounded border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)]"
                        >
                          {tx('Update IRIS Existing', 'Update Existing IRIS')}
                        </button>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-2 text-xs">
                        {(
                          [
                            ['createIrisCase', tx('Buat IRIS', 'Create IRIS')],
                            ['updateIrisSummary', tx('Update Summary', 'Update Summary')],
                            ['requireApproval', tx('Butuh Approval', 'Require Approval')],
                            ['sendEmailPdf', tx('Email PDF', 'Email PDF')],
                            ['uploadGdoc', tx('Upload GDoc', 'Upload GDoc')],
                            ['appendSheet', tx('Append Sheet', 'Append Sheet')],
                          ] as const
                        ).map(([k, lbl]) => (
                          <label key={k} className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={card.repeatOptions[k]}
                              onChange={(e) =>
                                updateDraft(card.id, {
                                  repeatOptions: { ...card.repeatOptions, preset: undefined, [k]: e.target.checked },
                                })
                              }
                            />
                            <span>{lbl}</span>
                          </label>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[var(--text-2)]">Raw Alert JSON (Wazuh / OpenSearch)</span>
                      {summary.ips.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1">
                          {summary.ips.map((ip) => (
                            <button
                              key={ip}
                              type="button"
                              onClick={() => onInspectIP(ip)}
                              className="font-mono-tabular text-xs px-2 py-0.5 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]"
                            >
                              {ip}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                    <textarea
                      rows={4}
                      value={card.rawAlert}
                      onChange={(e) => updateDraft(card.id, { rawAlert: e.target.value, statusNote: undefined, statusType: 'idle' })}
                      placeholder={tx('Tempel JSON alert Wazuh (single object, hits.hits array, atau NDJSON)...', 'Paste Wazuh alert JSON (single object, hits.hits array, or NDJSON)...')}
                      className="w-full px-3 py-2 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-xs text-[var(--text)]"
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-[var(--line)]">
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!canSendCard || enqueueMut.isPending}
                        onClick={() => validateAndEnqueue([card])}
                        className={`h-[34px] inline-flex items-center gap-1.5 px-3.5 rounded-lg text-xs font-semibold disabled:opacity-45 ${
                          effectiveDryRun || isRepeating
                            ? 'bg-[var(--amber)] text-white hover:opacity-90'
                            : 'bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)]'
                        }`}
                      >
                        <Send className="w-3.5 h-3.5" />
                        {isRepeating ? tx('Jalankan Repeat', 'Run Repeat') : tx('Kirim', 'Submit')}
                      </button>
                      <button
                        type="button"
                        onClick={() => duplicateDraft(card)}
                        className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)]"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        {tx('Duplikat', 'Duplicate')}
                      </button>
                    </div>
                    <span className="text-xs font-mono-tabular text-[var(--muted)]">
                      GPU {selectedGPU.toUpperCase()} · {effectiveDryRun ? 'Dry Run' : 'Live'}
                    </span>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Failsafe Halt Banner */}
      {failsafe?.halted && (
        <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] p-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <AlertTriangle className="w-5 h-5 text-[var(--rose)] shrink-0 mt-0.5" />
            <div className="space-y-1 min-w-0">
              <div className="text-xs font-bold text-[var(--rose)]">
                {tx('Antrian Dihentikan (Failsafe)', 'Queue Halted (Failsafe)')}
                {failsafe.haltedTicket && ` · ${failsafe.haltedTicket}`}
                {failsafe.haltedTenant && ` (${failsafe.haltedTenant})`}
              </div>
              <div className="text-xs text-[var(--text-2)]">
                {failsafe.haltedReason || tx('Job gagal atau dijeda manual — antrean berikutnya ditahan sementara.', 'Job failed or was paused manually — subsequent queued jobs are held.')}
                {totalQueuedAll > 0 && (
                  <span className="font-mono-tabular font-semibold"> · {tx(`${totalQueuedAll} job queued menunggu resume`, `${totalQueuedAll} queued job(s) waiting to resume`)}</span>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {failsafe.haltedByRunId && (
              <>
                <button
                  type="button"
                  onClick={() => onInspectRun(failsafe.haltedByRunId!)}
                  className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)]"
                >
                  <Eye className="w-3.5 h-3.5" />
                  {tx('Inspeksi Error', 'Inspect Error')}
                </button>
                <button
                  type="button"
                  disabled={retryAndResumeMut.isPending}
                  onClick={() => retryAndResumeMut.mutate(failsafe.haltedByRunId!)}
                  className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] text-xs font-semibold"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  {tx('Retry & Lanjutkan', 'Retry & Resume')}
                </button>
              </>
            )}
            <button
              type="button"
              disabled={resumeMut.isPending}
              onClick={() => resumeMut.mutate()}
              className="h-[34px] inline-flex items-center gap-1.5 px-3.5 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold"
            >
              <Play className="w-3.5 h-3.5" />
              {resumeMut.isPending ? tx('Melanjutkan...', 'Resuming...') : tx('Lanjutkan Antrian', 'Resume Queue')}
            </button>
          </div>
        </div>
      )}

      {/* Unified Server Queue Strip */}
      <SectionCard
        title={tx('Antrean Server', 'Server Queue')}
        action={
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono-tabular">
            {finishedRunCount > 0 && (
              <button
                type="button"
                onClick={() => setHideFinishedRuns((v) => !v)}
                className="px-2.5 py-0.5 rounded-full border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] font-sans font-medium"
              >
                {hideFinishedRuns ? tx(`Tampilkan Selesai/Batal (${finishedRunCount})`, `Show Done/Cancelled (${finishedRunCount})`) : tx('Sembunyikan Selesai/Batal', 'Hide Done/Cancelled')}
              </button>
            )}
            {failsafe?.halted ? (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[var(--rose-bg)] text-[var(--rose)] border border-[var(--rose-line)] font-semibold">
                <Pause className="w-3 h-3" />
                {tx('Dihentikan', 'Halted')}
              </span>
            ) : (
              <span className="text-[var(--muted)]">{tx(`${visibleRuns.length} job aktif`, `${visibleRuns.length} active job(s)`)}</span>
            )}
          </div>
        }
      >
        {visibleRuns.length === 0 ? (
          <EmptyState
            icon={<Send className="w-5 h-5" />}
            title={tx('Antrean server kosong', 'Server queue is empty')}
            description={tx('Isi form di atas lalu tekan Kirim Semua untuk menjalankan pipeline.', 'Fill out the form above and click Send All to run the pipeline.')}
          />
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {visibleRuns.map((r) => {
              const pct = stepProgressPct(r);
              const ips = extractIPsFromText(`${r.caseName || ''} ${r.classification || ''}`);
              const isRepeatingRun = r.mode === 'repeating';
              return (
                <div
                  key={r.id}
                  className={`rounded-lg border p-3 space-y-2 transition-colors ${
                    isRepeatingRun
                      ? 'border-[var(--amber-line)] bg-[var(--amber-bg)]/60 ring-1 ring-[var(--amber-line)]/40'
                      : 'border-[var(--line)] bg-[var(--surface-2)]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span
                        className={`font-mono-tabular text-xs font-bold ${
                          isRepeatingRun ? 'text-[var(--amber)]' : 'text-[var(--ws-accent-text)]'
                        }`}
                      >
                        {r.ticketNumber || r.id.slice(0, 14)}
                      </span>
                      <span className="text-xs font-mono-tabular uppercase px-2 py-0.5 rounded bg-[var(--control)] text-[var(--text-2)]">
                        {r.gpuHostId.toUpperCase()} · {r.tenant || '-'}
                      </span>
                      {isRepeatingRun && (
                        <span className="font-mono-tabular text-[10px] font-bold uppercase tracking-wide px-2 py-0.5 rounded-full border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]">
                          REPEATING
                        </span>
                      )}
                      {r.isDryRun && <StatusPill status="sandbox" label="DRY-RUN" />}
                      <SourceEngineBadge engine={r.sourceEngine} id={r.id} compact />
                    </div>
                    <div className="flex items-center gap-1.5">
                      {r.severity && <SeverityBadge severity={r.severity} />}
                      <StatusPill status={r.status} />
                    </div>
                  </div>

                  {r.caseName && <div className="text-xs font-medium text-[var(--text)] truncate">{r.caseName}</div>}

                  {ips.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {ips.map((ip) => (
                        <button
                          key={ip}
                          type="button"
                          onClick={() => onInspectIP(ip)}
                          className="font-mono-tabular text-xs px-2 py-0.5 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]"
                        >
                          {ip}
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono-tabular text-[var(--muted)]">
                      <span>{r.currentStep || r.status}</span>
                      <span>{pct}%</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-[var(--control)] overflow-hidden">
                      <div
                        className={`h-full transition-all duration-300 ${
                          isRepeatingRun ? 'bg-[var(--amber)]' : 'bg-[var(--ws-accent)]'
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>

                  {r.errorSummary && (
                    <div className="text-xs text-[var(--rose)] bg-[var(--rose-bg)] border border-[var(--rose-line)] rounded px-2.5 py-1.5">
                      {r.errorSummary}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-[var(--muted)]">
                    <span className="font-mono-tabular flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span>
                        {r.createdByName || tx('Analis', 'Analyst')} · IRIS {formatIrisID(r.irisCaseId)}
                      </span>
                      {r.toApprovalMs !== undefined && (
                        <span
                          title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(r.createdAt, locale)} → ${tx('Siap Approval', 'Approval Ready')}: ${formatTimestampWIB(r.approvalReadyAt, locale)}`}
                          className="text-[var(--text-2)]"
                        >
                          · {tx('Proses', 'Proc')} {formatDurationCompact(r.toApprovalMs, lang)}
                        </span>
                      )}
                      {r.totalDurationMs !== undefined && (
                        <span
                          title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(r.createdAt, locale)} → ${tx('Selesai Akhir', 'Completed')}: ${formatTimestampWIB(r.completedAt, locale)}`}
                          className="text-[var(--text-2)]"
                        >
                          · {tx('Total', 'Total')} {formatDurationCompact(r.totalDurationMs, lang)}
                        </span>
                      )}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={r.sourceEngine === 'diptera'}
                        title={r.sourceEngine === 'diptera' ? tx('Case diproses dari Diptera (n8n)', 'Case processed by Diptera (n8n)') : tx('Inspeksi step pipeline Mecoptera', 'Inspect Mecoptera pipeline steps')}
                        onClick={() => onInspectRun(r.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] disabled:opacity-45 disabled:cursor-not-allowed"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        {tx('Inspeksi', 'Inspect')}
                      </button>
                      {(r.status === 'queued' || r.status === 'running') && (
                        <button
                          type="button"
                          onClick={() => cancelMut.mutate(r.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--rose-line)] text-[var(--rose)] hover:bg-[var(--rose-bg)]"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          {tx('Batal', 'Cancel')}
                        </button>
                      )}
                      {(r.status === 'failed' || r.status === 'cancelled') && (
                        <button
                          type="button"
                          onClick={() => retryMut.mutate(r.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          Retry
                        </button>
                      )}
                      {!['queued', 'running', 'delivering'].includes(r.status) && (
                        <button
                          type="button"
                          disabled={dismissMut.isPending}
                          onClick={() => dismissMut.mutate(r.id)}
                          title={tx('Hilangkan dari daftar Antrean Server saja (tidak menghapus data Riwayat atau DFIR-IRIS)', 'Remove from Server Queue only (does not delete History or DFIR-IRIS)')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] disabled:opacity-50"
                        >
                          <X className="w-3.5 h-3.5" />
                          {tx('Hilangkan', 'Dismiss')}
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </SectionCard>

      <PurgeConfirmModal
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        title={tx('Purge Semua Antrean (3FA)', 'Purge All Queue Items (3FA)')}
        targetSummary={tx('Menghapus seluruh job antrean di database (ASOC & SOC)', 'Deletes all queue jobs in the database (ASOC & SOC)')}
        confirmPhrase="PURGE ANTRIAN"
        busy={purgeMut.isPending}
        consequences={[
          tx('Menghentikan seluruh eksekusi Ollama / Pipeline Worker yang sedang berjalan.', 'Stops all running Ollama / Pipeline Worker executions.'),
          tx('Menghapus case DFIR-IRIS terkait yang masih berstatus Open (Pre-Delete Guard melindungi case Closed).', 'Deletes associated Open DFIR-IRIS cases (Pre-Delete Guard protects Closed cases).'),
          tx('Mengosongkan antrean pipeline_runs di server.', 'Clears the server pipeline_runs queue.'),
        ]}
        onConfirm={(phrase) => purgeMut.mutate(phrase)}
      />
    </div>
  );
}
