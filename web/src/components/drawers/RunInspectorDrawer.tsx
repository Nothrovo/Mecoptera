import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  FileText,
  Loader2,
  Play,
  RefreshCw,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { copyToClipboard } from '../../lib/clipboard';
import {
  discoverGPUModels,
  getRunDetail,
  getRunStepDetail,
  listGPUs,
  reportDocxUrl,
  reportPdfUrl,
  resumeQueue,
  retryAllDeliveryChannels,
  retryDeliveryChannel,
  retryRunStep,
  type RetryStepPayload,
} from '../../lib/api';
import { formatIrisID } from '../../lib/numbering';
import { formatDurationCompact, formatTimestampWIB } from '../../lib/timing';
import { useI18n } from '../../lib/i18n';
import { ReportPreviewModal } from '../ui/ReportPreviewModal';
import { SeverityBadge, SlideDrawer, StatusPill } from '../ui/Primitives';
import { PipelineFlowchart, type FlowchartNodeData } from './PipelineFlowchart';

interface RetryWatchState {
  stepKey: string;
  baselineStepId: number;
  baselineAttempt: number;
  phase: 'running' | 'succeeded' | 'failed';
  message: string;
  attempt?: number;
}

const RIGHTBAR_STORAGE_KEY = 'mecoptera.drawer.nodeDetail.w';
const RIGHTBAR_MIN_W = 340;
const RIGHTBAR_MAX_W = 680;
const RIGHTBAR_DEFAULT_W = 460;

function clampRightbarWidth(width: number): number {
  const vwCap = typeof window !== 'undefined' ? Math.floor(window.innerWidth * 0.55) : RIGHTBAR_MAX_W;
  const upper = Math.max(RIGHTBAR_MIN_W, Math.min(RIGHTBAR_MAX_W, vwCap));
  return Math.max(RIGHTBAR_MIN_W, Math.min(upper, Math.round(width)));
}

function stageSnapshotKeyForStep(stepKey: string): 'stage1' | 'stage2' | 'stage3' | '' {
  if (stepKey === 'ai_stage_1') return 'stage1';
  if (stepKey === 'ai_stage_2') return 'stage2';
  if (stepKey === 'ai_stage_3') return 'stage3';
  return '';
}

export function RunInspectorDrawer({
  runId,
  onClose,
  onToast,
}: {
  runId: string | null;
  onClose: () => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const { tx, lang, locale } = useI18n();
  const qc = useQueryClient();
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedNodeTitle, setSelectedNodeTitle] = useState('');
  const [closingSnapshot, setClosingSnapshot] = useState<{ id: string; title: string } | null>(null);
  const [isDesktopLg, setIsDesktopLg] = useState(() => (typeof window !== 'undefined' ? window.innerWidth >= 1024 : true));
  const [rightbarWidth, setRightbarWidth] = useState<number>(() => {
    if (typeof window === 'undefined') return RIGHTBAR_DEFAULT_W;
    try {
      const saved = Number(window.localStorage.getItem(RIGHTBAR_STORAGE_KEY));
      if (Number.isFinite(saved) && saved > 0) return clampRightbarWidth(saved);
    } catch {
      // Ignore storage read errors
    }
    return clampRightbarWidth(RIGHTBAR_DEFAULT_W);
  });
  const [isResizingRightbar, setIsResizingRightbar] = useState(false);
  const [detailTab, setDetailTab] = useState<'output' | 'prompt' | 'input'>('output');
  const [pdfOpen, setPdfOpen] = useState(false);
  const [retryWatch, setRetryWatch] = useState<RetryWatchState | null>(null);
  const detailScrollRef = useRef<HTMLDivElement>(null);

  // Edit & Retry inline state
  const [editOpen, setEditOpen] = useState(false);
  const [editGpuHostId, setEditGpuHostId] = useState('a30');
  const [editModel, setEditModel] = useState('');
  const [editNumCtx, setEditNumCtx] = useState<number>(16384);
  const [editNumPredict, setEditNumPredict] = useState<number>(8192);
  const [editTemperature, setEditTemperature] = useState<string>('0.3');
  const [editPrompt, setEditPrompt] = useState('');
  const [editRawAlert, setEditRawAlert] = useState('');
  const [editIrisCaseId, setEditIrisCaseId] = useState('');
  const [editResumeQueue, setEditResumeQueue] = useState(true);

  const detailQuery = useQuery({
    queryKey: ['run-detail', runId],
    queryFn: () => getRunDetail(runId!, { lite: true }),
    enabled: Boolean(runId),
    staleTime: (q) => {
      const st = q.state.data?.run?.status ?? '';
      return ['queued', 'running', 'delivering'].includes(st) || retryWatch?.phase === 'running' ? 0 : 5 * 60_000;
    },
    gcTime: 15 * 60_000,
    refetchOnWindowFocus: false,
    refetchInterval: (q) => {
      const st = q.state.data?.run?.status ?? '';
      return ['queued', 'running', 'delivering'].includes(st) || retryWatch?.phase === 'running' ? 2000 : false;
    },
  });

  // Reset node selection & retry watcher whenever switching to a different run
  useEffect(() => {
    setSelectedNodeId(null);
    setSelectedNodeTitle('');
    setClosingSnapshot(null);
    setDetailTab('output');
    setRetryWatch(null);
    setEditOpen(false);
  }, [runId]);

  // Keep node details rendered during 300ms rightbar exit animation
  useEffect(() => {
    if (selectedNodeId) {
      setClosingSnapshot({ id: selectedNodeId, title: selectedNodeTitle });
      return;
    }
    const timer = window.setTimeout(() => setClosingSnapshot(null), 320);
    return () => window.clearTimeout(timer);
  }, [selectedNodeId, selectedNodeTitle]);

  const persistRightbarWidth = useCallback((w: number) => {
    if (typeof window === 'undefined') return;
    try {
      window.localStorage.setItem(RIGHTBAR_STORAGE_KEY, String(w));
    } catch {
      // Ignore storage write errors
    }
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onResize = () => {
      setIsDesktopLg(window.innerWidth >= 1024);
      setRightbarWidth((cur) => clampRightbarWidth(cur));
    };
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  const startRightbarResize = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!isDesktopLg || typeof window === 'undefined') return;
    e.preventDefault();
    e.stopPropagation();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    setIsResizingRightbar(true);
    let latest = rightbarWidth;
    const onMove = (ev: PointerEvent) => {
      latest = clampRightbarWidth(window.innerWidth - ev.clientX);
      setRightbarWidth(latest);
    };
    const onFinish = () => {
      setIsResizingRightbar(false);
      persistRightbarWidth(latest);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onFinish);
      window.removeEventListener('pointercancel', onFinish);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onFinish);
    window.addEventListener('pointercancel', onFinish);
  };

  const resetRightbarWidth = () => {
    const clamped = clampRightbarWidth(RIGHTBAR_DEFAULT_W);
    setRightbarWidth(clamped);
    persistRightbarWidth(clamped);
  };

  const onRightbarHandleKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = clampRightbarWidth(rightbarWidth + 24);
      setRightbarWidth(next);
      persistRightbarWidth(next);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      const next = clampRightbarWidth(rightbarWidth - 24);
      setRightbarWidth(next);
      persistRightbarWidth(next);
    } else if (e.key === 'Home') {
      e.preventDefault();
      resetRightbarWidth();
    }
  };

  // Always scroll detail pane back to top when switching flowchart nodes or runs
  useEffect(() => {
    detailScrollRef.current?.scrollTo({ top: 0, behavior: 'auto' });
  }, [selectedNodeId, runId]);

  const data = detailQuery.data;

  // Live retry watcher: update banner & fire truthful final toast only after execution finishes
  useEffect(() => {
    if (!data || !retryWatch || retryWatch.phase !== 'running') return;

    const newTargetStep = data.steps.findLast(
      (s) =>
        s.stepKey === retryWatch.stepKey &&
        (s.id > retryWatch.baselineStepId || s.attempt > retryWatch.baselineAttempt),
    );
    const anyNewFailed = data.steps.findLast((s) => s.id > retryWatch.baselineStepId && s.status === 'failed');

    if (newTargetStep) {
      if (newTargetStep.status === 'ok' || newTargetStep.status === 'sandbox_simulated') {
        const msg = `Retry ${retryWatch.stepKey} berhasil (Attempt #${newTargetStep.attempt})`;
        setRetryWatch((prev) => (prev ? { ...prev, phase: 'succeeded', attempt: newTargetStep.attempt, message: msg } : prev));
        onToast('success', msg);
        void qc.invalidateQueries({ queryKey: ['queue'] });
        void qc.invalidateQueries({ queryKey: ['approvals'] });
        void qc.invalidateQueries({ queryKey: ['history'] });
        return;
      }
      if (newTargetStep.status === 'failed') {
        const errDetail = newTargetStep.errorMessage || data.run.errorSummary || 'Eksekusi gagal';
        const msg = `Retry ${retryWatch.stepKey} gagal di Attempt #${newTargetStep.attempt}: ${errDetail}`;
        setRetryWatch((prev) => (prev ? { ...prev, phase: 'failed', attempt: newTargetStep.attempt, message: msg } : prev));
        onToast('error', msg);
        void qc.invalidateQueries({ queryKey: ['queue'] });
        return;
      }
    }

    if (anyNewFailed) {
      const errDetail = anyNewFailed.errorMessage || data.run.errorSummary || 'Eksekusi gagal';
      const msg = `Retry gagal di tahap ${anyNewFailed.stepKey} (Attempt #${anyNewFailed.attempt}): ${errDetail}`;
      setRetryWatch((prev) => (prev ? { ...prev, phase: 'failed', attempt: anyNewFailed.attempt, message: msg } : prev));
      onToast('error', msg);
      void qc.invalidateQueries({ queryKey: ['queue'] });
      return;
    }

    if (['waiting_approval', 'completed', 'delivering'].includes(data.run.status)) {
      const msg = `Retry ${retryWatch.stepKey} selesai · pipeline status: ${data.run.status}`;
      setRetryWatch((prev) => (prev ? { ...prev, phase: 'succeeded', message: msg } : prev));
      onToast('success', msg);
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      return;
    }

    const sawRetryScheduled = data.steps.some(
      (s) => s.id > retryWatch.baselineStepId && s.stepKey === 'retry_scheduled',
    );
    if (data.run.status === 'failed' && sawRetryScheduled && data.run.currentStep !== 'retry_queued') {
      const msg = `Retry gagal: ${data.run.errorSummary || 'Pipeline kembali berhenti karena error'}`;
      setRetryWatch((prev) => (prev ? { ...prev, phase: 'failed', message: msg } : prev));
      onToast('error', msg);
      void qc.invalidateQueries({ queryKey: ['queue'] });
    }
  }, [data, retryWatch, onToast, qc]);

  const resumeQueueMut = useMutation({
    mutationFn: resumeQueue,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['run-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      onToast('success', 'Antrean dilanjutkan kembali');
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : 'Gagal melanjutkan antrean'),
  });

  const retryStepMut = useMutation({
    mutationFn: async ({
      id,
      payload,
    }: {
      id: string;
      payload: RetryStepPayload;
      baselineStepId: number;
      baselineAttempt: number;
    }) => retryRunStep(id, payload),
    onSuccess: (res, vars) => {
      const stepKey = res.result?.retriedStep || vars.payload.stepKey || 'pipeline';
      setEditOpen(false);
      void qc.invalidateQueries({ queryKey: ['run-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['run-step-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['queue'] });

      if (res.result?.resumedDirectly) {
        const msg = `Retry ${stepKey} langsung berhasil (${res.result.status})`;
        setRetryWatch({
          stepKey,
          baselineStepId: vars.baselineStepId,
          baselineAttempt: vars.baselineAttempt,
          phase: 'succeeded',
          message: msg,
        });
        onToast('success', msg);
      } else {
        setRetryWatch({
          stepKey,
          baselineStepId: vars.baselineStepId,
          baselineAttempt: vars.baselineAttempt,
          phase: 'running',
          message: `Menjalankan ulang ${stepKey}... menunggu hasil Attempt #${vars.baselineAttempt + 1}`,
        });
        onToast(
          'info',
          `Retry ${stepKey} dijadwalkan ke worker${res.result?.queueResumed ? ' · Failsafe otomatis dilanjutkan' : ''}`,
        );
      }
    },
    onError: (err) => {
      void qc.invalidateQueries({ queryKey: ['run-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      onToast('error', err instanceof Error ? err.message : 'Retry step gagal');
    },
  });

  const triggerRetry = (payload: RetryStepPayload) => {
    if (!data) return;
    const steps = data.steps || [];
    const baselineStepId = steps.reduce((mx, s) => (s.id > mx ? s.id : mx), 0);
    const effectiveStep =
      (payload.overrideRawAlert?.trim() ? 'parse_alert' : payload.stepKey) ||
      steps.findLast((s) => s.status === 'failed')?.stepKey ||
      data.run.currentStep ||
      '';
    const matchingSteps = steps.filter((s) => s.stepKey === effectiveStep);
    const baselineAttempt = matchingSteps.length > 0 ? matchingSteps[matchingSteps.length - 1].attempt : 0;
    retryStepMut.mutate({ id: data.run.id, payload, baselineStepId, baselineAttempt });
  };

  const retryChannelMut = useMutation({
    mutationFn: ({ id, channel, force = false }: { id: string; channel: string; force?: boolean }) =>
      retryDeliveryChannel(id, channel, force),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['run-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['run-step-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      const ch = res?.channel;
      if (ch?.status === 'failed') {
        onToast('error', `Retry ${ch.channel} gagal: ${ch.error || 'lihat detail error'}`);
      } else if (ch?.status === 'skipped') {
        onToast('info', `Channel ${ch.channel} dilewati: ${ch.externalRef || 'konfigurasi nonaktif'}`);
      } else {
        onToast('success', `Channel ${ch?.channel || 'delivery'} selesai (${ch?.status || 'ok'})`);
      }
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : 'Retry channel gagal');
    },
  });

  const retryAllChannelsMut = useMutation({
    mutationFn: ({ id, force }: { id: string; force: boolean }) => retryAllDeliveryChannels(id, force),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['run-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['run-step-detail', runId] });
      void qc.invalidateQueries({ queryKey: ['queue'] });
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: ['history'] });
      const list = res?.channels ?? [];
      const failedCnt = list.filter((c) => c.status === 'failed').length;
      const okCnt = list.filter((c) => c.status === 'sent' || c.status === 'sandbox_simulated').length;
      if (failedCnt > 0) {
        onToast('error', `Fan-out retry selesai: ${okCnt} berhasil, ${failedCnt} gagal — cek Konsol Live SSE / node terkait.`);
      } else {
        onToast('success', `Fan-out delivery selesai (${okCnt}/${list.length} channel berhasil dijalankan).`);
      }
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : 'Retry fan-out delivery gagal');
    },
  });

  const handleSelectNode = (node: FlowchartNodeData) => {
    if (selectedNodeId === node.id) {
      setSelectedNodeId(null);
      setSelectedNodeTitle('');
      setEditOpen(false);
      return;
    }
    setSelectedNodeId(node.id);
    setSelectedNodeTitle(node.title);
    setDetailTab('output');
    setEditOpen(false);
    detailScrollRef.current?.scrollTo({ top: 0, behavior: 'auto' });
  };

  // Resolve currently inspected node data (or closing snapshot while animating out)
  const isRightbarOpen = Boolean(selectedNodeId);
  const displayNodeId = selectedNodeId || closingSnapshot?.id || null;
  const displayNodeTitle = selectedNodeId ? selectedNodeTitle : closingSnapshot?.title || '';
  const selectedStepKey = displayNodeId?.startsWith('step:') ? displayNodeId.slice(5) : undefined;
  const selectedStep =
    selectedStepKey && data
      ? data.steps.findLast((s) => s.stepKey === selectedStepKey)
      : undefined;
  const selectedChannelKey = displayNodeId?.startsWith('channel:') ? displayNodeId.slice(8) : undefined;
  const selectedChannel =
    selectedChannelKey && data
      ? data.deliveryChannels.find((c) => c.channel === selectedChannelKey)
      : undefined;
  const selectedChannelStepLog =
    selectedChannelKey && data
      ? data.steps.findLast((s) => s.stepKey === `delivery_${selectedChannelKey}`)
      : undefined;
  const activeStepLogId = selectedStep?.id ?? selectedChannelStepLog?.id ?? null;
  const stepDetailQ = useQuery({
    queryKey: ['run-step-detail', runId, activeStepLogId],
    queryFn: () => getRunStepDetail(runId!, activeStepLogId!),
    enabled: Boolean(runId && activeStepLogId),
    staleTime: 5 * 60_000,
    gcTime: 15 * 60_000,
    refetchOnWindowFocus: false,
  });
  const activeStep = selectedStep
    ? {
        ...selectedStep,
        ...(stepDetailQ.data?.id === selectedStep.id ? stepDetailQ.data : {}),
      }
    : undefined;
  const activeChannelStepLog = selectedChannelStepLog
    ? {
        ...selectedChannelStepLog,
        ...(stepDetailQ.data?.id === selectedChannelStepLog.id ? stepDetailQ.data : {}),
      }
    : undefined;
  const loadedRawAlert =
    (stepDetailQ.data?.id === activeStepLogId ? stepDetailQ.data?.rawAlert : undefined) ?? data?.run.rawAlert ?? '';
  const isApprovalSelected = displayNodeId === 'approval:gate';
  const isFanoutSelected = displayNodeId === 'hub:delivery';

  const selectedStageSnapKey = selectedStep ? stageSnapshotKeyForStep(selectedStep.stepKey) : '';
  const isSelectedAIStage = Boolean(selectedStageSnapKey);
  const isSelectedIRISStep =
    selectedStep?.stepKey === 'iris_update_summary' || selectedStep?.stepKey === 'iris_create';

  const gpusQ = useQuery({
    queryKey: ['gpus-inspector'],
    queryFn: listGPUs,
    enabled: Boolean(runId) && editOpen,
    staleTime: 60_000,
  });

  const modelsQ = useQuery({
    queryKey: ['gpu-models-inspector', editGpuHostId],
    queryFn: () => discoverGPUModels(editGpuHostId),
    enabled: Boolean(runId) && editOpen && isSelectedAIStage && Boolean(editGpuHostId),
    staleTime: 60_000,
  });

  const initEditForm = () => {
    if (!data || !selectedStep) return;
    const snapKey = stageSnapshotKeyForStep(selectedStep.stepKey);
    const snapMap = (data.run.stageModelsSnapshot?.[snapKey] as Record<string, unknown> | undefined) || {};
    setEditGpuHostId((selectedStep.gpuUsed || data.run.gpuHostId || 'a30').toLowerCase());
    setEditModel(String(snapMap.model || selectedStep.modelUsed || ''));
    setEditNumCtx(
      typeof snapMap.numCtx === 'number' && snapMap.numCtx > 0
        ? snapMap.numCtx
        : selectedStep.stepKey === 'ai_stage_1'
          ? 8192
          : 16384,
    );
    setEditNumPredict(
      typeof snapMap.numPredict === 'number' && snapMap.numPredict > 0
        ? snapMap.numPredict
        : selectedStep.stepKey === 'ai_stage_1'
          ? 2048
          : 8192,
    );
    setEditTemperature(
      typeof snapMap.temperature === 'number'
        ? String(snapMap.temperature)
        : selectedStep.stepKey === 'ai_stage_1'
          ? '0.15'
          : selectedStep.stepKey === 'ai_stage_2'
            ? '0.3'
            : '0.2',
    );
    setEditPrompt(activeStep?.promptSent || '');
    setEditRawAlert(loadedRawAlert || '');
    setEditIrisCaseId(data.run.irisCaseId || '');
    setEditResumeQueue(true);
    setEditOpen(true);
  };

  useEffect(() => {
    if (!editOpen || !stepDetailQ.data) return;
    if (stepDetailQ.data.promptSent && !editPrompt) {
      setEditPrompt(stepDetailQ.data.promptSent);
    }
    if (stepDetailQ.data.rawAlert && !editRawAlert) {
      setEditRawAlert(stepDetailQ.data.rawAlert);
    }
  }, [editOpen, stepDetailQ.data, editPrompt, editRawAlert]);

  const rawAlertJsonStatus = useMemo(() => {
    const trimmed = editRawAlert.trim();
    if (!trimmed) return { valid: false, label: 'Raw alert kosong' };
    try {
      JSON.parse(trimmed);
      return { valid: true, label: 'JSON valid' };
    } catch (e) {
      return {
        valid: false,
        label: `Bukan JSON tunggal (${e instanceof Error ? e.message : 'parse error'}) — tetap bisa dikirim sebagai NDJSON/log`,
      };
    }
  }, [editRawAlert]);

  const estPromptTokens = Math.ceil(editPrompt.length / 4);
  const promptRatio = editNumCtx > 0 ? estPromptTokens / editNumCtx : 0;

  const copyPayload = async (label: string, text: string) => {
    const ok = await copyToClipboard(text);
    onToast(ok ? 'info' : 'error', ok ? `${label} disalin ke clipboard` : 'Gagal menyalin ke clipboard');
  };

  const activeRunLive = Boolean(data && ['queued', 'running', 'delivering'].includes(data.run.status));
  const retryBusy = retryStepMut.isPending || retryWatch?.phase === 'running';

  return (
    <SlideDrawer
      open={Boolean(runId)}
      onClose={onClose}
      size="full"
      bodyClassName="flex-1 min-h-0 flex flex-col overflow-hidden"
      title={`Flowchart Inspector · ${data?.run.ticketNumber || runId || ''}`}
      subtitle={runId ?? ''}
    >
      {detailQuery.isLoading && <div className="p-5 text-xs text-[var(--muted)]">Memuat detail eksekusi...</div>}
      {detailQuery.isError && (
        <div className="m-5 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] p-3 text-xs text-[var(--rose)]">
          {detailQuery.error instanceof Error ? detailQuery.error.message : 'Gagal memuat run'}
        </div>
      )}

      {data && (
        <div className="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden">
          {/* Main Pane: Summary Bar + Banners + Restored Horizontal Flowchart */}
          <div className="flex-1 min-w-0 min-h-0 overflow-y-auto overscroll-contain [contain:layout_style] p-4 lg:p-5 space-y-4">
            {/* Summary Bar */}
            <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-bold text-[var(--text)]">
                {data.run.caseName || data.run.ticketNumber || data.run.id}
              </div>
              <div className="flex items-center gap-1.5">
                {activeRunLive && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[10px] font-semibold text-[var(--ws-accent-text)]">
                    <span className="w-1.5 h-1.5 rounded-full bg-[var(--ws-accent)] animate-ping" />
                    LIVE
                  </span>
                )}
                {data.run.severity && <SeverityBadge severity={data.run.severity} />}
                <StatusPill status={data.run.status} />
              </div>
            </div>
            <div className="text-xs font-mono-tabular text-[var(--muted)] flex flex-wrap gap-x-4 gap-y-1">
              <span>Workspace: {data.run.workspace.toUpperCase()}</span>
              <span>Tenant: {data.run.tenant || '-'}</span>
              <span>GPU: {data.run.gpuHostId?.toUpperCase() || '-'}</span>
              <span>IRIS: {formatIrisID(data.run.irisCaseId)}</span>
              <span>Stage Aktif: {data.run.currentStep || data.run.status}</span>
            </div>
            {(data.run.toApprovalMs !== undefined ||
              data.run.reviewWaitMs !== undefined ||
              data.run.deliveryMs !== undefined ||
              data.run.totalDurationMs !== undefined) && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px] font-mono-tabular">
                {data.run.toApprovalMs !== undefined && (
                  <span
                    title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(data.run.createdAt, locale)} → ${tx('Siap Approval', 'Approval Ready')}: ${formatTimestampWIB(data.run.approvalReadyAt, locale)}`}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
                  >
                    <span className="text-[var(--muted)]">{tx('Submit → Approval', 'Submit → Approval')}:</span>
                    <strong className="text-[var(--text)]">{formatDurationCompact(data.run.toApprovalMs, lang)}</strong>
                  </span>
                )}
                {data.run.reviewWaitMs !== undefined && (
                  <span
                    title={tx('Durasi menunggu keputusan reviewer', 'Time waiting for reviewer decision')}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
                  >
                    <span className="text-[var(--muted)]">{tx('Tunggu Review', 'Review Wait')}:</span>
                    <strong className="text-[var(--text)]">{formatDurationCompact(data.run.reviewWaitMs, lang)}</strong>
                  </span>
                )}
                {data.run.deliveryMs !== undefined && (
                  <span
                    title={tx('Durasi pengiriman setelah approval', 'Post-approval delivery duration')}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
                  >
                    <span className="text-[var(--muted)]">Delivery:</span>
                    <strong className="text-[var(--text)]">{formatDurationCompact(data.run.deliveryMs, lang)}</strong>
                  </span>
                )}
                {data.run.totalDurationMs !== undefined && (
                  <span
                    title={`${tx('Submit', 'Submitted')}: ${formatTimestampWIB(data.run.createdAt, locale)} → ${tx('Selesai Akhir', 'Completed')}: ${formatTimestampWIB(data.run.completedAt, locale)}`}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]"
                  >
                    <span>{tx('Total', 'Total')}:</span>
                    <strong>{formatDurationCompact(data.run.totalDurationMs, lang)}</strong>
                  </span>
                )}
              </div>
            )}
            {(data.run.hasReport || data.run.reportMarkdown) && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setPdfOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)]"
                >
                  <FileText className="w-3.5 h-3.5" />
                  Lihat PDF
                </button>
                <a
                  href={reportDocxUrl('run', data.run.id)}
                  download
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)]"
                >
                  <Download className="w-3.5 h-3.5" />
                  Unduh DOCX
                </a>
              </div>
            )}
            {data.run.errorSummary && (
              <div className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] px-2.5 py-1.5 text-xs text-[var(--rose)]">
                {data.run.errorSummary}
              </div>
            )}
            {!activeRunLive && (
              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                {data.run.status === 'failed' && (
                  <button
                    type="button"
                    disabled={retryBusy}
                    onClick={() => triggerRetry({ resumeQueue: true })}
                    title="Lanjutkan retry hanya dari tahap terakhir yang gagal (stage OK sebelumnya memakai checkpoint)"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold disabled:opacity-60"
                  >
                    {retryBusy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
                    {retryBusy ? 'Sedang Retry...' : 'Retry Tahap Gagal'}
                  </button>
                )}
                <button
                  type="button"
                  disabled={retryBusy}
                  onClick={() => triggerRetry({ stepKey: 'parse_alert', restartFromBeginning: true, resumeQueue: true })}
                  title="Jalankan ulang seluruh pipeline dari Parse Alert & AI (IRIS case existing tetap dipakai, tidak duplikat)"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)] disabled:opacity-60"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Ulangi dari Awal
                </button>
              </div>
            )}
          </div>

          {/* Failsafe Warning inside Inspector */}
          {data.failsafe?.halted && (
            <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--amber)]">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  Antrean Dihentikan ({data.failsafe.pausedBy === 'failsafe' ? 'Failsafe' : 'Dijeda Manual'})
                </div>
                {data.failsafe.haltedReason && (
                  <div className="text-[11px] opacity-85 font-mono-tabular truncate">
                    {data.failsafe.haltedReason}
                  </div>
                )}
              </div>
              <button
                type="button"
                disabled={resumeQueueMut.isPending}
                onClick={() => resumeQueueMut.mutate()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--surface)] hover:bg-[var(--surface-hover)] border border-[var(--amber-line)] text-[var(--amber)] font-semibold shrink-0 disabled:opacity-60"
              >
                {resumeQueueMut.isPending ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                Lanjutkan Antrean
              </button>
            </div>
          )}

          {/* Live Retry Outcome Banner */}
          {retryWatch && (
            <div
              className={`rounded-xl border px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs ${
                retryWatch.phase === 'running'
                  ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                  : retryWatch.phase === 'succeeded'
                    ? 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                    : 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                {retryWatch.phase === 'running' ? (
                  <Loader2 className="w-4 h-4 animate-spin shrink-0" />
                ) : retryWatch.phase === 'succeeded' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                )}
                <span className="font-mono-tabular break-words">{retryWatch.message}</span>
              </div>
              {retryWatch.phase !== 'running' && (
                <button
                  type="button"
                  onClick={() => setRetryWatch(null)}
                  className="p-1 rounded hover:bg-white/10 shrink-0"
                  aria-label="Tutup status retry"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          )}

          {/* Deterministic Fallback Warning Banner */}
          {(() => {
            const fbStep = (data.steps || []).findLast(
              (s) =>
                s.isFallback ||
                (s.stepKey === 'guardrail_markdown' &&
                  ((s.input as Record<string, unknown> | undefined)?.aiSource === 'deterministic_fallback' ||
                    (s.rawOutput || '').includes('fallback ke template deterministik'))),
            );
            if (!fbStep) return null;
            return (
              <div className="rounded-xl border border-[var(--amber-line)] bg-[var(--amber-bg)] px-3.5 py-2.5 flex items-start gap-2.5 text-xs text-[var(--amber)]">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold">Peringatan: Output AI Fall Back ke Template Deterministik</div>
                  <div className="text-[var(--text-2)]">
                    Output JSON dari <code>ai_stage_2</code> / <code>ai_stage_3</code> gagal di-parse saat menyusun laporan, sehingga narasi memakai fallback deterministik. Klik node <strong>6. AI Stage 2</strong> atau <strong>7. AI Stage 3</strong> untuk inspeksi lalu gunakan <strong>Retry dari Node Ini</strong>.
                  </div>
                </div>
              </div>
            );
          })()}

            {/* Interactive Horizontal Flowchart Canvas */}
            <PipelineFlowchart data={data} selectedNodeId={selectedNodeId} onSelectNode={handleSelectNode} />
          </div>

          {/* Animated & Resizable Conditional Rightbar: Slides smoothly from the right when a flowchart node is clicked */}
          <aside
            aria-label="Detail Node Flowchart"
            inert={!isRightbarOpen}
            style={isDesktopLg ? { width: isRightbarOpen ? `${rightbarWidth}px` : '0px' } : undefined}
            className={`relative shrink-0 overflow-hidden flex flex-col min-h-0 bg-[var(--surface-solid)] ${
              isResizingRightbar
                ? 'transition-none select-none'
                : 'transition-[width,max-height,opacity,border-color] duration-300 ease-[cubic-bezier(0.22,1,0.36,1)]'
            } ${
              isRightbarOpen
                ? 'w-full max-h-[50vh] lg:max-h-none opacity-100 border-t lg:border-t-0 lg:border-l border-[var(--line)] shadow-[-8px_0_24px_-12px_rgba(0,0,0,0.45)]'
                : 'w-full max-h-0 lg:max-h-none opacity-0 pointer-events-none border-transparent shadow-none'
            }`}
          >
            {isDesktopLg && isRightbarOpen && (
              <div
                role="separator"
                aria-orientation="vertical"
                aria-label="Ubah lebar panel detail node"
                aria-valuemin={RIGHTBAR_MIN_W}
                aria-valuemax={RIGHTBAR_MAX_W}
                aria-valuenow={rightbarWidth}
                tabIndex={0}
                title="Geser tepi untuk memperlebar/memperkecil detail node (double-click untuk reset)"
                onPointerDown={startRightbarResize}
                onDoubleClick={resetRightbarWidth}
                onKeyDown={onRightbarHandleKeyDown}
                className="hidden lg:flex group absolute inset-y-0 left-0 z-30 w-2.5 cursor-col-resize items-center justify-center touch-none focus-visible:outline-none"
              >
                <span
                  className={`w-1 h-12 rounded-full transition-colors duration-150 ${
                    isResizingRightbar
                      ? 'bg-[var(--ws-accent)] shadow-[0_0_10px_var(--ws-accent)]'
                      : 'bg-[var(--line-strong)]/60 group-hover:bg-[var(--ws-accent)] group-focus-visible:bg-[var(--ws-accent)]'
                  }`}
                />
              </div>
            )}
            <div
              style={isDesktopLg ? { width: `${rightbarWidth}px` } : undefined}
              className="w-full h-full flex flex-col min-h-0"
            >
              <div className="shrink-0 px-4 py-3 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-xs font-bold text-[var(--text)] truncate">
                    {displayNodeTitle || 'Detail Node'}
                  </div>
                  <div className="text-[11px] font-mono-tabular text-[var(--muted)] truncate">
                    {displayNodeId ? displayNodeId.replace(/^(?:step|channel|approval):/, '') : ''}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedNodeId(null);
                    setSelectedNodeTitle('');
                    setEditOpen(false);
                  }}
                  aria-label="Tutup detail node"
                  title="Tutup detail node"
                  className="p-1.5 rounded-lg border border-[var(--line)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] shrink-0"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <div ref={detailScrollRef} className="flex-1 min-h-0 overflow-y-auto overscroll-contain p-3.5 lg:p-4">
                <div className="rounded-xl border border-[var(--line-strong)] bg-[var(--surface)] p-3.5 space-y-2.5">
            {selectedStep ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono-tabular text-xs font-bold text-[var(--text)]">
                      {selectedStep.stepKey}
                    </span>
                    <StatusPill status={selectedStep.status} />
                    <span className="text-xs font-mono-tabular text-[var(--muted)]">
                      Attempt #{selectedStep.attempt} · {selectedStep.durationMs} ms
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {selectedStep.gpuUsed && (
                      <span className="text-xs font-mono-tabular px-2 py-0.5 rounded bg-[var(--control)] text-[var(--text-2)]">
                        GPU {selectedStep.gpuUsed.toUpperCase()}
                      </span>
                    )}
                    {selectedStep.tokensPerSec ? (
                      <span className="text-xs font-mono-tabular text-[var(--muted)]">
                        {selectedStep.tokensPerSec.toFixed(1)} tok/s
                      </span>
                    ) : null}
                    {!activeRunLive &&
                      (isSelectedAIStage ||
                        isSelectedIRISStep ||
                        selectedStep.stepKey === 'parse_alert' ||
                        selectedStep.status === 'failed' ||
                        data.run.status === 'failed') && (
                        <button
                          type="button"
                          onClick={() => (editOpen ? setEditOpen(false) : initEditForm())}
                          className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border text-xs font-semibold transition-colors ${
                            editOpen
                              ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                              : 'border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]'
                          }`}
                        >
                          <SlidersHorizontal className="w-3 h-3" />
                          {editOpen ? 'Tutup Editor' : 'Edit & Retry'}
                        </button>
                      )}
                    {!activeRunLive && (
                      <button
                        type="button"
                        disabled={retryBusy}
                        onClick={() => triggerRetry({ stepKey: selectedStep.stepKey, resumeQueue: true })}
                        title={
                          selectedStep.stepKey === 'ai_stage_2' ||
                          selectedStep.stepKey === 'ai_stage_3' ||
                          selectedStep.stepKey === 'guardrail_markdown'
                            ? 'Jalankan ulang mulai dari node ini (stage AI sebelumnya yang sudah OK memakai checkpoint)'
                            : 'Jalankan ulang pipeline mulai dari node ini'
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold disabled:opacity-60"
                      >
                        {retryBusy ? (
                          <Loader2 className="w-3 h-3 animate-spin" />
                        ) : (
                          <RefreshCw className="w-3 h-3" />
                        )}
                        Retry dari Node Ini
                      </button>
                    )}
                  </div>
                </div>

                {selectedStep.modelUsed && (
                  <div className="text-xs font-mono-tabular text-[var(--text-2)]">Model: {selectedStep.modelUsed}</div>
                )}

                {selectedStep.errorMessage && (
                  <div className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] px-3 py-2 text-xs font-mono-tabular text-[var(--rose)]">
                    Error: {selectedStep.errorMessage}
                  </div>
                )}

                {/* Edit Input / Prompt / Model Override & Retry Form */}
                {editOpen && (
                  <div className="mecoptera-pop-in rounded-xl border border-[var(--ws-accent-line)] bg-[var(--surface-2)] p-3.5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-bold text-[var(--text)]">
                        {isSelectedAIStage
                          ? `Edit Prompt & Parameter AI (${selectedStep.stepKey})`
                          : isSelectedIRISStep
                            ? `Edit Target IRIS Case ID (${selectedStep.stepKey})`
                            : `Edit Input Raw Alert & Ulangi Pipeline`}
                      </div>
                      {(selectedStep.stepKey === 'ai_stage_2' || selectedStep.stepKey === 'ai_stage_3') && (
                        <span className="text-[11px] font-mono-tabular px-2 py-0.5 rounded bg-[var(--green-bg)] border border-[var(--green-line)] text-[var(--green)]">
                          Checkpoint: Stage OK sebelumnya dipakai ulang
                        </span>
                      )}
                    </div>

                    {isSelectedAIStage ? (
                      <>
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs">
                          <label className="space-y-1">
                            <span className="text-[11px] font-semibold text-[var(--muted)] block">GPU Host</span>
                            <select
                              value={editGpuHostId}
                              onChange={(e) => setEditGpuHostId(e.target.value)}
                              className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-mono-tabular text-[var(--text)]"
                            >
                              {(gpusQ.data?.items?.length
                                ? gpusQ.data.items
                                : [
                                    { id: 'a30', name: 'GPU A30 (Primary)' },
                                    { id: 'gtx', name: 'GPU GTX (Secondary)' },
                                  ]
                              ).map((g) => (
                                <option key={g.id} value={g.id}>
                                  {g.id.toUpperCase()} · {g.name}
                                </option>
                              ))}
                            </select>
                          </label>

                          <label className="space-y-1 sm:col-span-2 lg:col-span-3">
                            <span className="text-[11px] font-semibold text-[var(--muted)] flex items-center justify-between">
                              <span>Model Ollama</span>
                              {modelsQ.isFetching ? (
                                <span className="font-mono-tabular text-[10px]">memuat daftar model...</span>
                              ) : modelsQ.data?.models?.length ? (
                                <span className="font-mono-tabular text-[10px]">
                                  {modelsQ.data.models.length} model tersedia di {editGpuHostId.toUpperCase()}
                                </span>
                              ) : null}
                            </span>
                            <input
                              type="text"
                              list="inspector-gpu-models"
                              value={editModel}
                              onChange={(e) => setEditModel(e.target.value)}
                              placeholder="Nama model Ollama..."
                              className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-mono-tabular text-[var(--text)]"
                            />
                            <datalist id="inspector-gpu-models">
                              {(modelsQ.data?.models || []).map((m) => (
                                <option key={m} value={m} />
                              ))}
                            </datalist>
                          </label>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                          <div className="space-y-1">
                            <span className="text-[11px] font-semibold text-[var(--muted)] block">num_ctx (Context)</span>
                            <input
                              type="number"
                              min={1024}
                              step={1024}
                              value={editNumCtx}
                              onChange={(e) => setEditNumCtx(Number(e.target.value) || 8192)}
                              className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-mono-tabular text-[var(--text)]"
                            />
                            <div className="flex flex-wrap gap-1 pt-0.5">
                              {[8192, 16384, 24576, 32768, 65536].map((ctxVal) => (
                                <button
                                  key={ctxVal}
                                  type="button"
                                  onClick={() => setEditNumCtx(ctxVal)}
                                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono-tabular border ${
                                    editNumCtx === ctxVal
                                      ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                                      : 'border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] hover:text-[var(--text)]'
                                  }`}
                                >
                                  {ctxVal >= 1024 ? `${ctxVal / 1024}k` : ctxVal}
                                </button>
                              ))}
                            </div>
                          </div>

                          <label className="space-y-1">
                            <span className="text-[11px] font-semibold text-[var(--muted)] block">
                              num_predict (Max Output)
                            </span>
                            <input
                              type="number"
                              min={256}
                              step={512}
                              value={editNumPredict}
                              onChange={(e) => setEditNumPredict(Number(e.target.value) || 4096)}
                              className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-mono-tabular text-[var(--text)]"
                            />
                          </label>

                          <label className="space-y-1">
                            <span className="text-[11px] font-semibold text-[var(--muted)] block">Temperature</span>
                            <input
                              type="number"
                              min={0}
                              max={2}
                              step={0.05}
                              value={editTemperature}
                              onChange={(e) => setEditTemperature(e.target.value)}
                              className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-mono-tabular text-[var(--text)]"
                            />
                          </label>
                        </div>

                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span className="text-[11px] font-semibold text-[var(--muted)]">
                              Prompt Sent (ubah jika ingin memendekkan / memperbaiki instruksi ke AI)
                            </span>
                            <div className="flex items-center gap-2">
                              <span className="text-[11px] font-mono-tabular text-[var(--muted)]">
                                {editPrompt.length.toLocaleString()} kar · ~{estPromptTokens.toLocaleString()} tok /{' '}
                                {editNumCtx.toLocaleString()} ctx
                              </span>
                              <button
                                type="button"
                                onClick={() => setEditPrompt(activeStep?.promptSent || '')}
                                className="px-2 py-0.5 rounded border border-[var(--line)] text-[11px] text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                              >
                                Reset
                              </button>
                            </div>
                          </div>
                          <textarea
                            rows={7}
                            value={editPrompt}
                            onChange={(e) => setEditPrompt(e.target.value)}
                            placeholder="(Kosong — biarkan kosong jika hanya mengubah Model / num_ctx)"
                            className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] p-2.5 text-xs font-mono-tabular text-[var(--text)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] focus:border-[var(--ws-accent-line)]"
                          />
                          {editPrompt.trim().length > 0 && editNumCtx > 0 && promptRatio >= 1 && (
                            <div className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] px-2.5 py-1.5 text-[11px] text-[var(--rose)]">
                              Perkiraan token prompt (~{estPromptTokens.toLocaleString()}) melebihi{' '}
                              <code>num_ctx</code> ({editNumCtx.toLocaleString()}). Naikkan <code>num_ctx</code>,
                              potong prompt di atas, atau ganti ke model dengan context window lebih besar.
                            </div>
                          )}
                          {editPrompt.trim().length > 0 && editNumCtx > 0 && promptRatio > 0.85 && promptRatio < 1 && (
                            <div className="rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] px-2.5 py-1.5 text-[11px] text-[var(--amber)]">
                              Prompt memakai {Math.round(promptRatio * 100)}% dari <code>num_ctx</code>. Disarankan
                              naikkan <code>num_ctx</code> agar masih cukup ruang untuk sistem prompt &amp; jawaban JSON.
                            </div>
                          )}
                        </div>
                      </>
                    ) : isSelectedIRISStep ? (
                      <div className="space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="text-[11px] font-semibold text-[var(--muted)]">
                            Target IRIS Case ID
                          </span>
                          <span className="text-[11px] font-mono-tabular text-[var(--muted)]">
                            Saat ini: {data.run.irisCaseId ? `#${data.run.irisCaseId}` : '(kosong)'}
                          </span>
                        </div>
                        <input
                          type="text"
                          value={editIrisCaseId}
                          onChange={(e) => setEditIrisCaseId(e.target.value)}
                          placeholder="Contoh: 2955 atau #2955 atau URL case?cid=2955"
                          className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3 py-2 text-xs font-mono-tabular text-[var(--text)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] focus:border-[var(--ws-accent-line)]"
                        />
                        <div className="text-[11px] text-[var(--muted)]">
                          Mengubah Target IRIS Case ID hanya memperbarui nomor case tujuan lalu langsung menjalankan
                          ulang tahap <code>{selectedStep.stepKey}</code> tanpa mengulang AI Stage 1–3.
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="text-[11px] font-semibold text-[var(--muted)]">
                            Raw Alert Payload (ubah jika ada field JSON rusak / log terlalu panjang)
                          </span>
                          <div className="flex items-center gap-2">
                            <span
                              className={`text-[11px] font-mono-tabular ${
                                rawAlertJsonStatus.valid ? 'text-[var(--green)]' : 'text-[var(--amber)]'
                              }`}
                            >
                              {rawAlertJsonStatus.label}
                            </span>
                            <button
                              type="button"
                              onClick={() => {
                                try {
                                  setEditRawAlert(JSON.stringify(JSON.parse(editRawAlert), null, 2));
                                } catch {
                                  onToast('error', 'Format JSON tidak berlaku untuk payload bukan JSON tunggal');
                                }
                              }}
                              className="px-2 py-0.5 rounded border border-[var(--line)] text-[11px] text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                            >
                              Format JSON
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditRawAlert(loadedRawAlert || '')}
                              className="px-2 py-0.5 rounded border border-[var(--line)] text-[11px] text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                            >
                              Reset
                            </button>
                          </div>
                        </div>
                        <textarea
                          rows={8}
                          value={editRawAlert}
                          onChange={(e) => setEditRawAlert(e.target.value)}
                          placeholder="Tempel Raw Alert JSON / log di sini..."
                          className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface)] p-2.5 text-xs font-mono-tabular text-[var(--text)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] focus:border-[var(--ws-accent-line)]"
                        />
                        <div className="text-[11px] text-[var(--muted)]">
                          Mengubah Raw Alert akan menjalankan ulang pipeline dari <code>parse_alert</code>.
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-[var(--line)]">
                      <label className="inline-flex items-center gap-2 text-xs text-[var(--text-2)] cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={editResumeQueue}
                          onChange={(e) => setEditResumeQueue(e.target.checked)}
                          className="rounded border-[var(--line)]"
                        />
                        Otomatis lanjutkan antrean jika Failsafe aktif
                      </label>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setEditOpen(false)}
                          className="px-3 py-1.5 rounded-lg border border-[var(--line)] text-xs font-semibold text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                        >
                          Batal
                        </button>
                        <button
                          type="button"
                          disabled={retryBusy}
                          onClick={() => {
                            if (isSelectedAIStage) {
                              const parsedTemp = Number.parseFloat(editTemperature);
                              const promptChanged =
                                editPrompt.trim() !== '' && editPrompt.trim() !== (activeStep?.promptSent || '').trim();
                              triggerRetry({
                                stepKey: selectedStep.stepKey,
                                resumeQueue: editResumeQueue,
                                overridePrompt: promptChanged ? editPrompt : undefined,
                                overrideStageConfig: {
                                  model: editModel.trim() || undefined,
                                  numCtx: editNumCtx > 0 ? editNumCtx : undefined,
                                  numPredict: editNumPredict > 0 ? editNumPredict : undefined,
                                  temperature: Number.isFinite(parsedTemp) ? parsedTemp : undefined,
                                  gpuHostId: editGpuHostId || undefined,
                                },
                              });
                            } else if (isSelectedIRISStep) {
                              const trimmedCid = editIrisCaseId.trim();
                              if (!trimmedCid) {
                                onToast('error', 'Target IRIS Case ID wajib diisi');
                                return;
                              }
                              triggerRetry({
                                stepKey: selectedStep.stepKey,
                                resumeQueue: editResumeQueue,
                                overrideIrisCaseId: trimmedCid,
                              });
                            } else {
                              const rawChanged =
                                editRawAlert.trim() !== '' && editRawAlert.trim() !== (loadedRawAlert || '').trim();
                              triggerRetry({
                                stepKey: selectedStep.stepKey,
                                resumeQueue: editResumeQueue,
                                overrideRawAlert: rawChanged ? editRawAlert : undefined,
                              });
                            }
                          }}
                          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold disabled:opacity-60"
                        >
                          {retryBusy ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <RefreshCw className="w-3.5 h-3.5" />
                          )}
                          Simpan Override &amp; Retry
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* Payload Tabs */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--line)] pb-2">
                  <div className="inline-flex gap-1">
                    {(
                      [
                        {
                          k: 'output',
                          label: 'Output / Response',
                          has: Boolean(activeStep?.rawOutput || selectedStep.hasOutput),
                        },
                        {
                          k: 'prompt',
                          label: 'Prompt Sent',
                          has: Boolean(activeStep?.promptSent || selectedStep.hasPrompt),
                        },
                        {
                          k: 'input',
                          label: 'Input JSON',
                          has: Boolean(activeStep?.input || selectedStep.hasInput),
                        },
                      ] as const
                    ).map((t) => (
                      <button
                        key={t.k}
                        type="button"
                        onClick={() => setDetailTab(t.k)}
                        className={`px-2.5 py-1 rounded-md text-xs font-semibold transition-colors ${
                          detailTab === t.k
                            ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]'
                            : 'text-[var(--muted)] hover:text-[var(--text)]'
                        }`}
                      >
                        {t.label}
                        {!t.has ? ' (kosong)' : ''}
                      </button>
                    ))}
                  </div>
                  {(() => {
                    const copyContent =
                      detailTab === 'output'
                        ? activeStep?.rawOutput || ''
                        : detailTab === 'prompt'
                          ? activeStep?.promptSent || ''
                          : activeStep?.input
                            ? JSON.stringify(activeStep.input, null, 2)
                            : '';
                    return copyContent ? (
                      <button
                        type="button"
                        onClick={() => void copyPayload(detailTab, copyContent)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[var(--line)] text-xs text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                      >
                        <Copy className="w-3 h-3" />
                        Salin
                      </button>
                    ) : null;
                  })()}
                </div>

                {detailTab === 'output' && (
                  <pre className="p-3 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] font-mono-tabular text-xs max-h-[420px] overflow-auto whitespace-pre-wrap break-words">
                    {activeStep?.rawOutput
                      ? activeStep.rawOutput
                      : selectedStep.hasOutput && stepDetailQ.isFetching
                        ? 'Memuat output tahap...'
                        : '(Belum ada output untuk tahap ini)'}
                  </pre>
                )}
                {detailTab === 'prompt' && (
                  <pre className="p-3 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] font-mono-tabular text-xs max-h-[420px] overflow-auto whitespace-pre-wrap break-words">
                    {activeStep?.promptSent
                      ? activeStep.promptSent
                      : selectedStep.hasPrompt && stepDetailQ.isFetching
                        ? 'Memuat prompt tahap...'
                        : '(Tahap ini tidak mengirim prompt AI)'}
                  </pre>
                )}
                {detailTab === 'input' && (
                  <pre className="p-3 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] font-mono-tabular text-xs max-h-[420px] overflow-auto whitespace-pre-wrap break-words">
                    {activeStep?.input
                      ? JSON.stringify(activeStep.input, null, 2)
                      : selectedStep.hasInput && stepDetailQ.isFetching
                        ? 'Memuat input tahap...'
                        : '(Tidak ada data input)'}
                  </pre>
                )}
              </>
            ) : isFanoutSelected ? (
              (() => {
                const fanoutOrder = ['email_smtp', 'gdoc_drive', 'raw_alert_drive', 'sheets_mttd', 'telegram_notif'];
                const byKey = new Map(data.deliveryChannels.map((c) => [c.channel, c]));
                const busy = retryAllChannelsMut.isPending || retryChannelMut.isPending;
                const failedCnt = data.deliveryChannels.filter((c) => c.status === 'failed').length;
                const okCnt = data.deliveryChannels.filter((c) => c.status === 'sent' || c.status === 'sandbox_simulated').length;

                return (
                  <div className="space-y-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="font-bold text-[var(--text)]">Delivery Fan-Out Controller</div>
                        <div className="text-[11px] font-mono-tabular text-[var(--muted)]">
                          {okCnt} berhasil · {failedCnt} gagal · {fanoutOrder.length} channel utama
                        </div>
                      </div>
                      <StatusPill status={failedCnt > 0 ? 'failed' : okCnt > 0 ? 'ok' : 'pending'} />
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => retryAllChannelsMut.mutate({ id: data.run.id, force: false })}
                        title="Jalankan hanya channel yang gagal / belum berjalan (aman untuk email yang sudah terkirim)"
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold disabled:opacity-50"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${retryAllChannelsMut.isPending ? 'animate-spin' : ''}`} />
                        Retry Channel Gagal
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => retryAllChannelsMut.mutate({ id: data.run.id, force: true })}
                        title="Paksa eksekusi ulang semua channel termasuk yang berstatus sent/skipped (berguna jika hasil tidak masuk ke target, mis. Sheets/GDoc)"
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] font-semibold hover:opacity-90 disabled:opacity-50"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${retryAllChannelsMut.isPending ? 'animate-spin' : ''}`} />
                        Force Retry Semua Channel
                      </button>
                    </div>

                    <div className="rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)]/50 px-3 py-2 text-[11px] text-[var(--text-2)]">
                      Gunakan <strong>Force Retry Semua Channel</strong> atau retry pada node channel di bawah jika status tercatat berhasil tetapi data belum masuk ke target (misal Google Sheets / Drive), dengan tetap berhati-hati agar tidak mengirim ulang <code>email_smtp</code> bila tidak diinginkan.
                    </div>

                    <div className="space-y-2 pt-1">
                      {fanoutOrder.map((chKey) => {
                        const ch = byKey.get(chKey);
                        const st = ch?.status || 'pending';
                        return (
                          <div
                            key={chKey}
                            className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-2.5 flex items-center justify-between gap-2"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="font-mono-tabular font-bold text-[var(--text)]">{chKey}</span>
                                <StatusPill status={st} />
                                <span className="text-[11px] font-mono-tabular text-[var(--muted)]">
                                  Attempt #{ch?.attemptCount ?? 0}
                                </span>
                              </div>
                              <div className="text-[11px] font-mono-tabular text-[var(--muted)] truncate mt-0.5">
                                {ch?.lastError || ch?.externalRef || 'Belum dijalankan'}
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => retryChannelMut.mutate({ id: data.run.id, channel: chKey, force: true })}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold text-[var(--text-2)] shrink-0 disabled:opacity-50"
                            >
                              <RefreshCw className={`w-3 h-3 ${retryChannelMut.isPending ? 'animate-spin' : ''}`} />
                              Retry
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })()
            ) : selectedChannelKey ? (
              (() => {
                const chStatus = selectedChannel?.status || 'pending';
                const chAttempts = selectedChannel?.attemptCount ?? 0;
                const alreadySent = chStatus === 'sent' || chStatus === 'sandbox_simulated';
                const busy = retryChannelMut.isPending || retryAllChannelsMut.isPending;

                return (
                  <div className="space-y-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono-tabular font-bold text-[var(--text)]">{selectedChannelKey}</span>
                        <StatusPill status={chStatus} />
                        <span className="font-mono-tabular text-[var(--muted)]">Attempt #{chAttempts}</span>
                        {selectedChannelStepLog && (
                          <span className="font-mono-tabular text-[var(--muted)]">
                            · {selectedChannelStepLog.durationMs} ms
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => retryChannelMut.mutate({ id: data.run.id, channel: selectedChannelKey, force: true })}
                        title={
                          alreadySent
                            ? 'Paksa jalankan ulang channel ini meskipun status sebelumnya berhasil'
                            : 'Jalankan / retry channel delivery ini'
                        }
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg font-semibold disabled:opacity-50 ${
                          chStatus === 'failed' || chStatus === 'pending'
                            ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)]'
                            : 'border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] hover:opacity-90'
                        }`}
                      >
                        <RefreshCw className={`w-3 h-3 ${retryChannelMut.isPending ? 'animate-spin' : ''}`} />
                        {alreadySent ? 'Ulangi Paksa (Force Retry)' : 'Retry Channel'}
                      </button>
                    </div>

                    {alreadySent && selectedChannelKey === 'email_smtp' && (
                      <div className="rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] px-3 py-2 text-[11px] text-[var(--amber)]">
                        Perhatian: channel <code>email_smtp</code> sudah tercatat terkirim. Menekan <strong>Ulangi Paksa</strong> akan mengirim email ulang ke penerima.
                      </div>
                    )}

                    {selectedChannel?.externalRef && (
                      <div className="rounded-lg bg-[var(--surface-2)] border border-[var(--line)] px-3 py-2 font-mono-tabular text-[var(--text-2)] break-all">
                        Referensi / URL: {selectedChannel.externalRef}
                      </div>
                    )}
                    {selectedChannel?.lastError && (
                      <div className="rounded-lg bg-[var(--rose-bg)] border border-[var(--rose-line)] px-3 py-2 font-mono-tabular text-[var(--rose)] break-words">
                        Error: {selectedChannel.lastError}
                      </div>
                    )}
                    {!selectedChannel && (
                      <div className="rounded-lg bg-[var(--surface-2)] border border-[var(--line)] px-3 py-2 text-[var(--muted)]">
                        Channel ini belum memiliki catatan eksekusi pada run ini. Anda dapat langsung menjalankannya dengan tombol <strong>Retry Channel</strong> di atas.
                      </div>
                    )}

                    {activeChannelStepLog && (
                      <div className="space-y-1.5 pt-1 border-t border-[var(--line)]">
                        <div className="text-[11px] font-semibold text-[var(--text-2)]">
                          Log Eksekusi Terakhir (Attempt #{activeChannelStepLog.attempt} · {activeChannelStepLog.durationMs} ms)
                        </div>
                        <pre className="p-3 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] font-mono-tabular text-xs max-h-[380px] overflow-auto whitespace-pre-wrap break-words">
                          {activeChannelStepLog.rawOutput ||
                            activeChannelStepLog.errorMessage ||
                            (activeChannelStepLog.hasOutput && stepDetailQ.isFetching
                              ? 'Memuat detail log...'
                              : '(Tidak ada detail log tambahan)')}
                        </pre>
                      </div>
                    )}
                  </div>
                );
              })()
            ) : isApprovalSelected ? (
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-[var(--text)]">Approval Gate</span>
                  <StatusPill status={data.approval?.status || data.run.status} />
                </div>
                {data.approval ? (
                  <div className="text-[var(--text-2)] space-y-1 font-mono-tabular">
                    <div>Approval ID: {data.approval.id}</div>
                    <div>Pembuat: {data.approval.createdByName || '-'}</div>
                    <div>Reviewer: {data.approval.decidedBy || 'Menunggu reviewer'}</div>
                    {data.approval.reason && <div>Catatan: {data.approval.reason}</div>}
                  </div>
                ) : (
                  <div className="text-[var(--muted)]">Menunggu pipeline mencapai tahap Approval atau pengiriman otomatis.</div>
                )}
              </div>
            ) : selectedStepKey ? (
              <div className="space-y-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono-tabular font-bold text-[var(--text)]">{selectedStepKey}</span>
                    <StatusPill
                      status={
                        selectedStepKey === 'iris_create' && data.run.irisCaseId
                          ? 'skipped'
                          : data.run.status === 'cancelled' || data.run.status === 'deleted'
                            ? 'skipped'
                            : 'pending'
                      }
                    />
                  </div>
                  {!activeRunLive && (data.run.status === 'failed' || data.run.status === 'cancelled') && (
                    <button
                      type="button"
                      disabled={retryBusy}
                      onClick={() => triggerRetry({ stepKey: selectedStepKey, resumeQueue: true })}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold disabled:opacity-60"
                    >
                      <RefreshCw className="w-3 h-3" />
                      Retry dari Node Ini
                    </button>
                  )}
                </div>
                <div className="rounded-lg bg-[var(--surface-2)] border border-[var(--line)] px-3 py-2 text-[var(--text-2)]">
                  {selectedStepKey === 'iris_create' && data.run.irisCaseId ? (
                    <>
                      Tahap <b>4. Create IRIS</b> dilewati karena job ini sudah membawa IRIS Case ID{' '}
                      <span className="font-mono-tabular font-bold">#{data.run.irisCaseId}</span> (dari input manual /
                      mode repeating / draft lama), sehingga langsung memakai case tersebut pada tahap <b>9. Update IRIS</b>.
                    </>
                  ) : (
                    <>Tahap ini belum menghasilkan log eksekusi (menunggu giliran atau pipeline berhenti pada tahap sebelumnya).</>
                  )}
                </div>
              </div>
              ) : (
                <div className="text-xs text-[var(--muted)] text-center py-6">
                  Klik salah satu node pada flowchart untuk melihat detail, error log, prompt, dan output tahap tersebut.
                </div>
              )}
                </div>
              </div>
            </div>
          </aside>
        </div>
      )}
      {(data?.run.hasReport || data?.run.reportMarkdown) && (
        <ReportPreviewModal
          open={pdfOpen}
          onClose={() => setPdfOpen(false)}
          title={data.run.caseName || data.run.ticketNumber || data.run.id}
          pdfUrl={reportPdfUrl('run', data.run.id, false)}
          docxUrl={reportDocxUrl('run', data.run.id)}
        />
      )}
    </SlideDrawer>
  );
}
