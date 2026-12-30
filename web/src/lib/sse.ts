import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';

export interface SSEConsoleLogEvent {
  id: number;
  timestamp: string;
  level: string;
  component: string;
  message: string;
  fields?: Record<string, unknown>;
}

export interface SSEApprovalNotification {
  eventType: 'approval.created' | 'approval.decided' | 'approval.reopened';
  approvalId?: string;
  runId?: string;
  irisCaseId?: string;
  caseName?: string;
  tenant?: string;
  severity?: string;
  workspace?: string;
  decision?: string;
  reason?: string;
  decidedBy?: string;
  reopenedBy?: string;
}

export interface SSERevisionProgress {
  approvalId: string;
  runId?: string;
  percent: number;
  stage: string;
  message: string;
  gpu?: string;
  model?: string;
  tokens?: number;
  tokensPerSec?: number;
  sections?: string[];
}

function parseEventPayload<T>(ev: MessageEvent<string>): T | null {
  try {
    const parsed = JSON.parse(ev.data) as { payload?: T } | T;
    if (parsed && typeof parsed === 'object' && 'payload' in parsed && (parsed as { payload?: T }).payload) {
      return (parsed as { payload: T }).payload;
    }
    return parsed as T;
  } catch {
    return null;
  }
}

export function useDipteraSSE(
  enabled: boolean,
  onConsoleLog?: (entry: SSEConsoleLogEvent) => void,
  onApprovalEvent?: (ev: SSEApprovalNotification) => void,
) {
  const qc = useQueryClient();
  const [connected, setConnected] = useState(false);
  const consoleRef = useRef(onConsoleLog);
  consoleRef.current = onConsoleLog;
  const approvalEventRef = useRef(onApprovalEvent);
  approvalEventRef.current = onApprovalEvent;

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }

    const es = new EventSource('/api/v3/events', { withCredentials: true });

    const pendingKeys = new Map<string, readonly unknown[]>();
    let flushTimer: number | null = null;
    const flushInvalidations = () => {
      flushTimer = null;
      if (pendingKeys.size === 0) return;
      const batch = Array.from(pendingKeys.values());
      pendingKeys.clear();
      for (const queryKey of batch) {
        void qc.invalidateQueries({ queryKey });
      }
    };
    const scheduleInvalidate = (queryKey: readonly unknown[]) => {
      pendingKeys.set(JSON.stringify(queryKey), queryKey);
      if (flushTimer === null) {
        flushTimer = window.setTimeout(flushInvalidations, 180);
      }
    };

    es.addEventListener('connected', () => setConnected(true));
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);

    const invalidateByRunPayload = (ev: MessageEvent<string>, includeHistoryList: boolean) => {
      const payload = parseEventPayload<Record<string, unknown>>(ev);
      const runId = typeof payload?.runId === 'string' ? payload.runId : '';
      scheduleInvalidate(['queue']);
      scheduleInvalidate(['counters']);
      if (includeHistoryList) {
        scheduleInvalidate(['history', 'list']);
      }
      if (runId) {
        scheduleInvalidate(['run-detail', runId]);
        scheduleInvalidate(['run-step-detail', runId]);
      }
    };

    const invalidateApprovalsFromPayload = (payload: Record<string, unknown> | null, includeHistory = true) => {
      const approvalId = typeof payload?.approvalId === 'string' ? payload.approvalId : '';
      const runId = typeof payload?.runId === 'string' ? payload.runId : '';
      scheduleInvalidate(['approvals', 'list']);
      scheduleInvalidate(['approvals', 'badge']);
      if (approvalId) {
        scheduleInvalidate(['approvals', 'detail', approvalId]);
      }
      scheduleInvalidate(['queue']);
      if (includeHistory) {
        scheduleInvalidate(['history', 'list']);
      }
      if (runId) {
        scheduleInvalidate(['run-detail', runId]);
        scheduleInvalidate(['run-step-detail', runId]);
      }
      scheduleInvalidate(['rejections']);
    };

    const refreshRejections = () => {
      scheduleInvalidate(['rejections']);
      scheduleInvalidate(['approvals', 'list']);
      scheduleInvalidate(['approvals', 'badge']);
    };

    const refreshDelivery = (ev: MessageEvent<string>) => {
      const payload = parseEventPayload<Record<string, unknown>>(ev);
      const runId = typeof payload?.runId === 'string' ? payload.runId : '';
      scheduleInvalidate(['approvals', 'list']);
      scheduleInvalidate(['approvals', 'detail']);
      scheduleInvalidate(['queue']);
      if (runId) {
        scheduleInvalidate(['run-detail', runId]);
        scheduleInvalidate(['run-step-detail', runId]);
      } else {
        scheduleInvalidate(['run-detail']);
        scheduleInvalidate(['run-step-detail']);
      }
    };

    es.addEventListener('queue.updated', (ev: MessageEvent<string>) => invalidateByRunPayload(ev, true));
    es.addEventListener('queue.halted', (ev: MessageEvent<string>) => invalidateByRunPayload(ev, false));
    es.addEventListener('run.step', (ev: MessageEvent<string>) => invalidateByRunPayload(ev, false));
    es.addEventListener('counters.updated', () => scheduleInvalidate(['counters']));
    es.addEventListener('history.updated', () => {
      scheduleInvalidate(['history', 'list']);
      scheduleInvalidate(['history', 'detail']);
    });
    es.addEventListener('stats.updated', () => scheduleInvalidate(['stats']));
    es.addEventListener('approval.created', (ev: MessageEvent<string>) => {
      const payload = parseEventPayload<Record<string, unknown>>(ev);
      invalidateApprovalsFromPayload(payload, true);
      if (payload) {
        approvalEventRef.current?.({
          eventType: 'approval.created',
          approvalId: String(payload.approvalId || ''),
          runId: String(payload.runId || ''),
          irisCaseId: String(payload.irisCaseId || ''),
          caseName: String(payload.caseName || ''),
          tenant: String(payload.tenant || ''),
          severity: String(payload.severity || ''),
          workspace: String(payload.workspace || ''),
        });
      }
    });
    es.addEventListener('approval.updated', (ev: MessageEvent<string>) => {
      invalidateApprovalsFromPayload(parseEventPayload<Record<string, unknown>>(ev), true);
    });
    es.addEventListener('approval.decided', (ev: MessageEvent<string>) => {
      const payload = parseEventPayload<Record<string, unknown>>(ev);
      invalidateApprovalsFromPayload(payload, true);
      if (payload) {
        approvalEventRef.current?.({
          eventType: 'approval.decided',
          approvalId: String(payload.approvalId || ''),
          runId: String(payload.runId || ''),
          irisCaseId: String(payload.irisCaseId || ''),
          caseName: String(payload.caseName || ''),
          tenant: String(payload.tenant || ''),
          workspace: String(payload.workspace || ''),
          decision: String(payload.decision || payload.status || ''),
          reason: String(payload.reason || ''),
          decidedBy: String(payload.decidedBy || ''),
        });
      }
    });
    es.addEventListener('approval.revised', (ev: MessageEvent<string>) => {
      invalidateApprovalsFromPayload(parseEventPayload<Record<string, unknown>>(ev), false);
    });
    es.addEventListener('approval.reopened', (ev: MessageEvent<string>) => {
      const payload = parseEventPayload<Record<string, unknown>>(ev);
      invalidateApprovalsFromPayload(payload, true);
      if (payload) {
        approvalEventRef.current?.({
          eventType: 'approval.reopened',
          approvalId: String(payload.approvalId || ''),
          runId: String(payload.runId || ''),
          irisCaseId: String(payload.irisCaseId || ''),
          caseName: String(payload.caseName || ''),
          tenant: String(payload.tenant || ''),
          workspace: String(payload.workspace || ''),
          reopenedBy: String(payload.reopenedBy || ''),
        });
      }
    });
    es.addEventListener('approval.revision_progress', (ev: MessageEvent<string>) => {
      const payload = parseEventPayload<SSERevisionProgress>(ev);
      if (payload?.approvalId) {
        window.dispatchEvent(new CustomEvent<SSERevisionProgress>('mecoptera:revision-progress', { detail: payload }));
      }
    });
    es.addEventListener('approval.expired', (ev: MessageEvent<string>) => {
      invalidateApprovalsFromPayload(parseEventPayload<Record<string, unknown>>(ev), true);
    });
    es.addEventListener('rejection.created', refreshRejections);
    es.addEventListener('rejection.updated', refreshRejections);
    es.addEventListener('delivery.updated', refreshDelivery);
    es.addEventListener('manual_email.updated', () => scheduleInvalidate(['manual-emails']));
    es.addEventListener('soc_feed.updated', (ev: MessageEvent<string>) => {
      const payload = parseEventPayload<{ excludesUpdated?: boolean }>(ev);
      scheduleInvalidate(['soc-feed', 'overview']);
      scheduleInvalidate(['soc-feed', 'clusters']);
      if (payload?.excludesUpdated) {
        scheduleInvalidate(['soc-feed', 'excludes']);
      }
    });

    es.addEventListener('console.log', (ev: MessageEvent<string>) => {
      const entry = parseEventPayload<SSEConsoleLogEvent>(ev as unknown as MessageEvent<string>);
      if (entry && typeof entry.message === 'string') {
        consoleRef.current?.(entry);
      }
    });

    return () => {
      if (flushTimer !== null) {
        window.clearTimeout(flushTimer);
        flushTimer = null;
      }
      pendingKeys.clear();
      setConnected(false);
      es.close();
    };
  }, [enabled, qc]);

  return { connected };
}
