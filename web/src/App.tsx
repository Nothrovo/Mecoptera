import { useQuery, useQueryClient } from '@tanstack/react-query';
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { RejectionBanner, rejectionDismissToken } from './components/layout/RejectionBanner';
import { Sidebar, type NavKey } from './components/layout/Sidebar';
import { Topbar, type ThemeMode, type WorkspaceKey } from './components/layout/Topbar';
import { GlacierSnowCanvas } from './components/ui/GlacierSnowCanvas';
import { ErrorBoundary, ToastStack, type ToastItem } from './components/ui/Primitives';
import {
  fetchHealthz,
  fetchMeta,
  getAuthMe,
  getStudioOverview,
  getUIPreferences,
  listRejections,
  logout,
  saveUIPreferences,
  type UserOnboardingState,
} from './lib/api';
import { clearLiveConsoleEntries, pushLiveConsoleEntry } from './lib/consoleStore';
import { createEmptyDraft, loadDrafts, saveDrafts } from './lib/draftsDb';
import { useI18n } from './lib/i18n';
import { useAppRouter } from './lib/router';
import { useDipteraSSE, type SSEApprovalNotification } from './lib/sse';
import { useSessionGuard } from './lib/useSessionGuard';
import {
  DEFAULT_WORKSPACE_APPEARANCE,
  applyWorkspaceAppearanceToDOM,
  getActiveWorkspaceAppearance,
  hydrateWorkspaceAppearanceFromServer,
  setActiveAppearanceUser,
  subscribeUserAppearanceMutation,
  useWorkspaceAppearance,
  type WorkspaceAppearanceMap,
} from './lib/workspaceTheme';

const DeduplicationView = lazy(() =>
  import('./views/DeduplicationView').then((m) => ({ default: m.DeduplicationView })),
);
const LoginView = lazy(() =>
  import('./components/auth/LoginView').then((m) => ({ default: m.LoginView })),
);
const AccountModal = lazy(() =>
  import('./components/auth/AccountModal').then((m) => ({ default: m.AccountModal })),
);
const ActorQuickDrawer = lazy(() =>
  import('./components/drawers/ActorQuickDrawer').then((m) => ({ default: m.ActorQuickDrawer })),
);
const RunInspectorDrawer = lazy(() =>
  import('./components/drawers/RunInspectorDrawer').then((m) => ({ default: m.RunInspectorDrawer })),
);
const LazyCommandPalette = lazy(() =>
  import('./components/layout/CommandPalette').then((m) => ({ default: m.CommandPalette })),
);
const QueueView = lazy(() => import('./views/QueueView').then((m) => ({ default: m.QueueView })));
const HistoryView = lazy(() => import('./views/HistoryView').then((m) => ({ default: m.HistoryView })));
const ApprovalView = lazy(() => import('./views/ApprovalView').then((m) => ({ default: m.ApprovalView })));
const EmailSenderView = lazy(() => import('./views/EmailSenderView').then((m) => ({ default: m.EmailSenderView })));
const RecommendationLibraryView = lazy(() =>
  import('./views/RecommendationLibraryView').then((m) => ({ default: m.RecommendationLibraryView })),
);
const StatsView = lazy(() => import('./views/StatsView').then((m) => ({ default: m.StatsView })));
const WazuhHitView = lazy(() => import('./views/WazuhHitView').then((m) => ({ default: m.WazuhHitView })));
const ActorSearchView = lazy(() => import('./views/ActorSearchView').then((m) => ({ default: m.ActorSearchView })));
const StudioView = lazy(() => import('./views/StudioView').then((m) => ({ default: m.StudioView })));
const TroubleshootingView = lazy(() => import('./views/TroubleshootingView').then((m) => ({ default: m.TroubleshootingView })));
const SettingsView = lazy(() => import('./views/SettingsView').then((m) => ({ default: m.SettingsView })));
const AboutView = lazy(() => import('./views/AboutView').then((m) => ({ default: m.AboutView })));
const InteractiveTutorialOverlay = lazy(() =>
  import('./components/onboarding/InteractiveTutorialOverlay').then((m) => ({
    default: m.InteractiveTutorialOverlay,
  })),
);
const FirstTimeOnboardingModal = lazy(() =>
  import('./components/onboarding/FirstTimeOnboardingModal').then((m) => ({
    default: m.FirstTimeOnboardingModal,
  })),
);

const THEME_STORAGE_KEY = 'diptera.theme.v1';
const SIDEBAR_STORAGE_KEY = 'diptera.sidebar.open.v1';
const REDUCED_EFFECTS_STORAGE_PREFIX = 'mecoptera.ui.reducedEffects.v2:';
const DISMISSED_REJECTIONS_STORAGE_PREFIX = 'mecoptera.ui.dismissedRejections.v1:';
const ONBOARDING_STORAGE_PREFIX = 'mecoptera.ui.onboarding.v1:';
const ONBOARDING_VERSION = 1;

function readUserOnboarding(userId: string): UserOnboardingState | null {
  try {
    const raw = localStorage.getItem(`${ONBOARDING_STORAGE_PREFIX}${userId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<UserOnboardingState>;
    if (!parsed || typeof parsed !== 'object' || !parsed.status) return null;
    if (parsed.status !== 'completed' && parsed.status !== 'dismissed' && parsed.status !== 'read_about') {
      return null;
    }
    return {
      version: typeof parsed.version === 'number' ? parsed.version : ONBOARDING_VERSION,
      status: parsed.status,
      ...(typeof parsed.quizScore === 'number' ? { quizScore: parsed.quizScore } : {}),
      ...(typeof parsed.quizTotal === 'number' ? { quizTotal: parsed.quizTotal } : {}),
      updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

function writeUserOnboarding(userId: string, state: UserOnboardingState): void {
  try {
    localStorage.setItem(`${ONBOARDING_STORAGE_PREFIX}${userId}`, JSON.stringify(state));
  } catch {
    // ignore storage restriction
  }
}

function readDismissedRejections(userId: string): string[] {
  try {
    const raw = sessionStorage.getItem(`${DISMISSED_REJECTIONS_STORAGE_PREFIX}${userId}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

function writeDismissedRejections(userId: string, tokens: string[]): void {
  try {
    sessionStorage.setItem(`${DISMISSED_REJECTIONS_STORAGE_PREFIX}${userId}`, JSON.stringify(tokens));
  } catch {
    // ignore storage restriction
  }
}

function readOSReducedMotion(): boolean {
  try {
    return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
  } catch {
    return false;
  }
}

function readUserReducedEffects(userId: string): boolean {
  try {
    const raw = localStorage.getItem(`${REDUCED_EFFECTS_STORAGE_PREFIX}${userId}`);
    if (raw === '1' || raw === 'true') return true;
    if (raw === '0' || raw === 'false') return false;
    return readOSReducedMotion();
  } catch {
    return readOSReducedMotion();
  }
}

function writeUserReducedEffects(userId: string, value: boolean): void {
  try {
    localStorage.setItem(`${REDUCED_EFFECTS_STORAGE_PREFIX}${userId}`, value ? '1' : '0');
  } catch {
    // ignore storage restriction
  }
}

function getOSTheme(): ThemeMode {
  try {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function readStoredThemeOverride(): ThemeMode | null {
  try {
    const raw = localStorage.getItem(THEME_STORAGE_KEY);
    return raw === 'light' || raw === 'dark' ? raw : null;
  } catch {
    return null;
  }
}

function readInitialTheme(): ThemeMode {
  return readStoredThemeOverride() ?? getOSTheme();
}

function syncThemeDOM(resolved: ThemeMode, isOverride: boolean) {
  document.documentElement.dataset.theme = resolved;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute('content', isOverride ? resolved : 'light dark');
  }
}

function readInitialSidebar(): boolean {
  try {
    const raw = localStorage.getItem(SIDEBAR_STORAGE_KEY);
    return raw === null ? true : raw === 'true';
  } catch {
    return true;
  }
}

export function App() {
  const { tx } = useI18n();
  const qc = useQueryClient();
  const { route, navigate } = useAppRouter();
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [reducedEffects, setReducedEffects] = useState<boolean>(readOSReducedMotion);
  const reducedEffectsRef = useRef(reducedEffects);
  reducedEffectsRef.current = reducedEffects;
  const savePrefsTimerRef = useRef<number | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(readInitialSidebar);
  const [workspace, setWorkspace] = useState<WorkspaceKey>('asoc');
  const workspaceAppearance = useWorkspaceAppearance();
  const activeNav: NavKey = route.nav;
  const setActiveNav = useCallback(
    (key: NavKey) => {
      navigate(key);
    },
    [navigate],
  );
  const [quickSearchOpen, setQuickSearchOpen] = useState(false);
  const [accountModalOpen, setAccountModalOpen] = useState(false);
  const [inspectRunId, setInspectRunId] = useState<string | null>(() => route.inspectRunId ?? null);
  const [inspectIP, setInspectIP] = useState<string | null>(null);
  const everOpenedRef = useRef({ quick: false, account: false, actor: false, run: false });
  if (quickSearchOpen) everOpenedRef.current.quick = true;
  if (accountModalOpen) everOpenedRef.current.account = true;
  if (inspectIP !== null) everOpenedRef.current.actor = true;
  if (inspectRunId !== null) everOpenedRef.current.run = true;
  const [actorInitialQuery, setActorInitialQuery] = useState<string>(() => route.query ?? '');
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [dismissedRejectionKeys, setDismissedRejectionKeys] = useState<string[]>([]);
  const [onboardingState, setOnboardingState] = useState<UserOnboardingState | null>(null);
  const onboardingStateRef = useRef<UserOnboardingState | null>(null);
  onboardingStateRef.current = onboardingState;
  const [tutorialOpen, setTutorialOpen] = useState(false);
  const seenNotifRef = useRef<Map<string, number>>(new Map());

  useEffect(() => {
    if (route.nav === 'actors' && route.query !== undefined) {
      setActorInitialQuery(route.query);
    }
  }, [route.nav, route.query]);

  useEffect(() => {
    if (route.nav === 'history') {
      setInspectRunId(route.inspectRunId ?? null);
    }
  }, [route.nav, route.inspectRunId]);

  const pushToast = useCallback(
    (
      tone: ToastItem['tone'],
      text: string,
      opts?: { title?: string; actionLabel?: string; onAction?: () => void; durationMs?: number },
    ) => {
      const id = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [
        ...prev.slice(-3),
        { id, tone, text, title: opts?.title, actionLabel: opts?.actionLabel, onAction: opts?.onAction },
      ]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((x) => x.id !== id));
      }, opts?.durationMs ?? 5500);
    },
    [],
  );

  useEffect(() => {
    const override = readStoredThemeOverride();
    syncThemeDOM(theme, override !== null);
  }, [theme]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key !== THEME_STORAGE_KEY) return;
      const next = e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : getOSTheme();
      setTheme(next);
      syncThemeDOM(next, e.newValue === 'light' || e.newValue === 'dark');
    };
    window.addEventListener('storage', onStorage);

    const mql = window.matchMedia?.('(prefers-color-scheme: dark)');
    const onSystemChange = (ev: MediaQueryListEvent) => {
      if (readStoredThemeOverride() !== null) return;
      const next: ThemeMode = ev.matches ? 'dark' : 'light';
      setTheme(next);
      syncThemeDOM(next, false);
    };
    mql?.addEventListener('change', onSystemChange);

    return () => {
      window.removeEventListener('storage', onStorage);
      mql?.removeEventListener('change', onSystemChange);
    };
  }, []);

  const handleToggleTheme = useCallback(() => {
    const next: ThemeMode = theme === 'light' ? 'dark' : 'light';
    const osTheme = getOSTheme();
    try {
      if (next === osTheme) {
        localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        localStorage.setItem(THEME_STORAGE_KEY, next);
      }
    } catch {
      // ignore storage restriction
    }
    syncThemeDOM(next, next !== osTheme);
    setTheme(next);
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_STORAGE_KEY, String(sidebarOpen));
    } catch {
      // ignore
    }
  }, [sidebarOpen]);

  useEffect(() => {
    document.documentElement.dataset.reducedEffects = reducedEffects ? '1' : '0';
  }, [reducedEffects]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setQuickSearchOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const authQ = useQuery({
    queryKey: ['auth-me'],
    queryFn: () => getAuthMe(),
    retry: false,
  });

  const user = authQ.data?.user;
  const currentUserId = user?.id ?? null;
  const isAuthenticated = Boolean(user);

  const cancelPendingPrefSave = useCallback(() => {
    if (savePrefsTimerRef.current !== null) {
      window.clearTimeout(savePrefsTimerRef.current);
      savePrefsTimerRef.current = null;
    }
  }, []);

  const scheduleSavePreferences = useCallback(
    (
      uid: string,
      nextThemes: WorkspaceAppearanceMap,
      nextReduced: boolean,
      nextOnboarding?: UserOnboardingState | null,
    ) => {
      cancelPendingPrefSave();
      const resolvedOnboarding = nextOnboarding === undefined ? onboardingStateRef.current : nextOnboarding;
      savePrefsTimerRef.current = window.setTimeout(() => {
        savePrefsTimerRef.current = null;
        void saveUIPreferences({
          workspaceThemes: nextThemes,
          reducedEffects: nextReduced,
          ...(resolvedOnboarding ? { onboarding: resolvedOnboarding } : {}),
        }).catch(() => {
          // Keep user-scoped localStorage copy even if network save fails transiently.
        });
      }, 400);
      void uid;
    },
    [cancelPendingPrefSave],
  );

  // Sync active user scope whenever login state or user ID changes.
  useEffect(() => {
    cancelPendingPrefSave();
    setActiveAppearanceUser(currentUserId);
    setTutorialOpen(false);
    if (!currentUserId) {
      const osReduced = readOSReducedMotion();
      setReducedEffects(osReduced);
      setDismissedRejectionKeys([]);
      setOnboardingState(null);
      applyWorkspaceAppearanceToDOM('asoc', theme === 'dark', DEFAULT_WORKSPACE_APPEARANCE);
    } else {
      setReducedEffects(readUserReducedEffects(currentUserId));
      setDismissedRejectionKeys(readDismissedRejections(currentUserId));
      setOnboardingState(readUserOnboarding(currentUserId));
    }
    return () => {
      cancelPendingPrefSave();
    };
  }, [currentUserId, cancelPendingPrefSave]);

  const prefsQ = useQuery({
    queryKey: ['auth-preferences', currentUserId],
    queryFn: getUIPreferences,
    enabled: Boolean(currentUserId),
    staleTime: 60_000,
  });

  // Hydrate server-saved preferences strictly for the matching logged-in user.
  useEffect(() => {
    if (!currentUserId || !prefsQ.data || prefsQ.data.userId !== currentUserId) return;
    const serverPrefs = prefsQ.data.preferences ?? {};
    hydrateWorkspaceAppearanceFromServer(currentUserId, serverPrefs.workspaceThemes);
    if (typeof serverPrefs.reducedEffects === 'boolean') {
      setReducedEffects(serverPrefs.reducedEffects);
      writeUserReducedEffects(currentUserId, serverPrefs.reducedEffects);
    }
    if (serverPrefs.onboarding && typeof serverPrefs.onboarding === 'object' && serverPrefs.onboarding.status) {
      setOnboardingState(serverPrefs.onboarding);
      writeUserOnboarding(currentUserId, serverPrefs.onboarding);
    }
  }, [currentUserId, prefsQ.data]);

  const persistOnboarding = useCallback(
    (next: UserOnboardingState) => {
      setOnboardingState(next);
      onboardingStateRef.current = next;
      if (currentUserId) {
        writeUserOnboarding(currentUserId, next);
        scheduleSavePreferences(currentUserId, getActiveWorkspaceAppearance(), reducedEffectsRef.current, next);
      }
    },
    [currentUserId, scheduleSavePreferences],
  );

  // Persist explicit user edits to that user's DB record (never triggered on hydration or logout).
  useEffect(() => {
    return subscribeUserAppearanceMutation((mutatedUserId, nextMap) => {
      if (!currentUserId || mutatedUserId !== currentUserId) return;
      scheduleSavePreferences(mutatedUserId, nextMap, reducedEffectsRef.current);
    });
  }, [currentUserId, scheduleSavePreferences]);

  useEffect(() => {
    if (!currentUserId) {
      document.documentElement.dataset.workspace = 'asoc';
      applyWorkspaceAppearanceToDOM('asoc', theme === 'dark', DEFAULT_WORKSPACE_APPEARANCE);
      return;
    }
    document.documentElement.dataset.workspace = workspace;
    applyWorkspaceAppearanceToDOM(workspace, theme === 'dark', workspaceAppearance);
  }, [currentUserId, workspace, theme, workspaceAppearance]);

  const handleToggleReducedEffects = useCallback(() => {
    setReducedEffects((prev) => {
      const next = !prev;
      if (currentUserId) {
        writeUserReducedEffects(currentUserId, next);
        scheduleSavePreferences(currentUserId, getActiveWorkspaceAppearance(), next);
      }
      return next;
    });
  }, [currentUserId, scheduleSavePreferences]);

  const healthQ = useQuery({
    queryKey: ['healthz'],
    queryFn: fetchHealthz,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
  });

  const metaQ = useQuery({
    queryKey: ['v3-meta'],
    queryFn: fetchMeta,
    enabled: isAuthenticated,
  });

  const handleApprovalEvent = useCallback(
    (ev: SSEApprovalNotification) => {
      const dedupKey = `${ev.eventType}:${ev.approvalId || ev.runId || ''}:${ev.decision || ''}`;
      const now = Date.now();
      const prevAt = seenNotifRef.current.get(dedupKey);
      if (prevAt && now - prevAt < 4000) return;
      seenNotifRef.current.set(dedupKey, now);

      const wsNorm = ev.workspace?.toLowerCase();
      const wsTarget: WorkspaceKey | undefined =
        wsNorm === 'soc' || wsNorm === 'poc' || wsNorm === 'asoc' ? wsNorm : undefined;
      const openApproval = ev.approvalId
        ? () => {
            if (wsTarget) setWorkspace(wsTarget);
            navigate('approvals', {
              approvalId: ev.approvalId,
              ...(ev.decision === 'rejected' ? { approvalStatus: 'rejected' } : {}),
            });
          }
        : undefined;

      const caseLabel = `${ev.irisCaseId ? `#${ev.irisCaseId} - ` : ''}${ev.caseName || ev.tenant || ev.approvalId || 'Case'}`;

      if (ev.eventType === 'approval.created') {
        pushToast('success', tx('Otomatis dihapus dari daftar Antrian karena sudah masuk Approval.', 'Automatically removed from Queue as it moved to Approval.'), {
          title: tx(
            `Case selesai & masuk Approval (${ev.tenant || (ev.workspace || 'SOC').toUpperCase()})`,
            `Case completed & moved to Approval (${ev.tenant || (ev.workspace || 'SOC').toUpperCase()})`,
          ),
          actionLabel: openApproval ? tx('Buka Approval', 'Open Approval') : undefined,
          onAction: openApproval,
          durationMs: 7500,
        });
        return;
      }

      if (ev.eventType === 'approval.reopened') {
        pushToast('info', `${caseLabel} — ${tx(`dibuka ulang oleh ${ev.reopenedBy || 'Analis'} untuk edit / retry ulang.`, `reopened by ${ev.reopenedBy || 'Analyst'} for edit / retry.`)}`, {
          title: tx('Case dibuka ulang', 'Case reopened'),
          actionLabel: openApproval ? tx('Buka Approval', 'Open Approval') : undefined,
          onAction: openApproval,
          durationMs: 6500,
        });
        return;
      }

      if (ev.decision === 'approved') {
        pushToast('success', `${caseLabel} — ${tx('delivery post-approval dilanjutkan.', 'post-approval delivery resumed.')}`, {
          title: tx('Approval disetujui', 'Approval approved'),
          durationMs: 6500,
        });
      } else if (ev.decision === 'cancelled') {
        pushToast('info', `${caseLabel} — ${tx('dihentikan di Approval (DFIR-IRIS dipertahankan).', 'stopped in Approval (DFIR-IRIS preserved).')}`, {
          title: tx('Case dibatalkan', 'Case cancelled'),
          durationMs: 6500,
        });
      } else if (ev.decision === 'rejected') {
        pushToast('error', `${caseLabel} — ${ev.reason || tx('Perlu perbaikan', 'Needs revision')}`, {
          title: tx('Approval ditolak', 'Approval rejected'),
          actionLabel: openApproval ? tx('Buka Approval', 'Open Approval') : undefined,
          onAction: openApproval,
          durationMs: 7500,
        });
      }
    },
    [navigate, pushToast, tx],
  );

  const { connected: sseConnected } = useDipteraSSE(isAuthenticated, pushLiveConsoleEntry, handleApprovalEvent);

  const rejectionsQ = useQuery({
    queryKey: ['rejections', 'open'],
    queryFn: () => listRejections('open'),
    enabled: isAuthenticated,
    refetchInterval: sseConnected ? 60000 : 15000,
    refetchIntervalInBackground: false,
  });
  const openRejections = rejectionsQ.data?.items ?? [];
  const dismissedRejectionSet = new Set(dismissedRejectionKeys);
  const visibleRejectionsCount = openRejections.filter((r) => !dismissedRejectionSet.has(rejectionDismissToken(r))).length;
  const rejectionBannerHidden = openRejections.length > 0 && visibleRejectionsCount === 0;

  const handleDismissRejections = useCallback(
    (tokens: string[]) => {
      if (tokens.length === 0) return;
      setDismissedRejectionKeys((prev) => {
        const merged = Array.from(new Set([...prev, ...tokens]));
        if (currentUserId) writeDismissedRejections(currentUserId, merged);
        return merged;
      });
    },
    [currentUserId],
  );

  const handleReopenRejections = useCallback(() => {
    setDismissedRejectionKeys([]);
    if (currentUserId) writeDismissedRejections(currentUserId, []);
    navigate('approvals', { approvalStatus: 'rejected' });
  }, [currentUserId, navigate]);

  const handleLoadDedupDrafts = useCallback(
    async (
      items: Array<{ clusterId: string; tenant: string; ruleDescription?: string; eventCount?: number; rawAlert: string }>,
      targetWs: WorkspaceKey,
    ) => {
      if (items.length === 0) return;

      let canonicalTenants: Array<{ key: string; label: string }> = [];
      try {
        const overview = await qc.fetchQuery({
          queryKey: ['studio-overview'],
          queryFn: getStudioOverview,
          staleTime: 60_000,
        });
        const wp = overview.workspaceProfiles.find((w) => w.workspace === targetWs);
        canonicalTenants = (wp?.tenants ?? []).map((t) => ({ key: t.key, label: t.label }));
      } catch {
        canonicalTenants = [];
      }

      const resolveTenant = (rawTenant: string): string => {
        const t = rawTenant.trim();
        if (!t) return '';
        const lower = t.toLowerCase();
        const match = canonicalTenants.find(
          (c) => c.key.trim().toLowerCase() === lower || c.label.trim().toLowerCase() === lower,
        );
        return match ? match.key : '';
      };

      const newCards = items.map((item) => {
        const matchedTenant = resolveTenant(item.tenant);
        const card = createEmptyDraft(targetWs, matchedTenant);
        card.mode = 'reporting';
        card.rawAlert = item.rawAlert;
        card.ticketAuto = true;
        card.autoNumber = true;
        card.statusType = 'idle';
        const parts = [`Dedup ${item.clusterId}`];
        if (item.eventCount && item.eventCount > 0) {
          parts.push(`${item.eventCount.toLocaleString('id-ID')} events`);
        }
        if (!matchedTenant && item.tenant.trim()) {
          parts.push(
            tx(
              `tenant upstream: ${item.tenant.trim()} (pilih tenant)`,
              `upstream tenant: ${item.tenant.trim()} (select tenant)`,
            ),
          );
        }
        card.statusNote = parts.join(' · ');
        return card;
      });

      const { drafts: existing } = await loadDrafts();
      const nonEmptyExisting = existing.filter(
        (d) => d.rawAlert.trim() || d.tenant.trim() || d.ticketNumber.trim(),
      );
      await saveDrafts([...newCards, ...nonEmptyExisting]);

      setWorkspace(targetWs);
      navigate('queue');
      window.dispatchEvent(
        new CustomEvent('diptera:drafts-updated', {
          detail: {
            draftId: newCards[0]?.id,
            draftIds: newCards.map((c) => c.id),
            mode: 'reporting',
          },
        }),
      );
      pushToast(
        'success',
        tx(
          `${newCards.length} cluster dimasukkan ke Form Antrian — silakan periksa lalu klik Kirim`,
          `${newCards.length} cluster(s) loaded into Queue Form — review and click Send`,
        ),
      );
    },
    [navigate, pushToast, qc, tx],
  );

  const handleRepeatFromMeta = useCallback(
    async (meta: { workspace?: string; tenant?: string; ticketNumber?: string; irisCaseId?: string }) => {
      const wsRaw = (meta.workspace || '').toLowerCase();
      const targetWs: WorkspaceKey = wsRaw === 'soc' ? 'soc' : wsRaw === 'poc' ? 'poc' : 'asoc';
      const { drafts: existing } = await loadDrafts();
      const card = createEmptyDraft(targetWs, meta.tenant ?? '');
      card.mode = targetWs !== 'soc' ? 'repeating' : 'reporting';
      card.ticketNumber = (meta.ticketNumber ?? '').trim();
      card.ticketAuto = !card.ticketNumber;
      card.autoNumber = !card.ticketNumber;
      card.irisCaseId = (meta.irisCaseId ?? '').trim();
      card.caseIdAuto = false;
      card.forceManualCaseId = Boolean(card.irisCaseId);
      await saveDrafts([card, ...existing]);

      setWorkspace(targetWs);
      setActiveNav('queue');
      window.dispatchEvent(new CustomEvent('diptera:drafts-updated', { detail: { draftId: card.id, mode: card.mode } }));
      pushToast(
        'success',
        tx(
          `${targetWs !== 'soc' ? 'Draft Repeating' : 'Draft Duplikat'} disiapkan (${card.tenant || targetWs.toUpperCase()}${card.irisCaseId ? ` · IRIS #${card.irisCaseId}` : ''}) — silakan tempel raw log`,
          `${targetWs !== 'soc' ? 'Repeating Draft' : 'Duplicate Draft'} prepared (${card.tenant || targetWs.toUpperCase()}${card.irisCaseId ? ` · IRIS #${card.irisCaseId}` : ''}) — paste raw log`,
        ),
      );
    },
    [pushToast, setActiveNav, tx],
  );

  const handleSessionExpired = useCallback(
    (message: string) => {
      cancelPendingPrefSave();
      setActiveAppearanceUser(null);
      setReducedEffects(readOSReducedMotion());
      applyWorkspaceAppearanceToDOM('asoc', theme === 'dark', DEFAULT_WORKSPACE_APPEARANCE);
      clearLiveConsoleEntries();
      setSessionNotice(message || 'Sesi berakhir, silakan login ulang');
      qc.clear();
      void qc.invalidateQueries({ queryKey: ['auth-me'] });
    },
    [cancelPendingPrefSave, qc, theme],
  );

  useSessionGuard({
    enabled: isAuthenticated && (authQ.data?.authEnabled ?? true),
    session: authQ.data?.session ?? null,
    onExpired: handleSessionExpired,
  });

  const handleLogout = async () => {
    cancelPendingPrefSave();
    await logout();
    setSessionNotice(null);
    setActiveAppearanceUser(null);
    setReducedEffects(readOSReducedMotion());
    applyWorkspaceAppearanceToDOM('asoc', theme === 'dark', DEFAULT_WORKSPACE_APPEARANCE);
    clearLiveConsoleEntries();
    qc.clear();
    void qc.invalidateQueries({ queryKey: ['auth-me'] });
  };

  if (authQ.isLoading) {
    return (
      <>
        <GlacierSnowCanvas enabled={!reducedEffects} />
        <div className="min-h-dvh bg-transparent flex flex-col items-center justify-center gap-3 text-xs font-mono-tabular text-[var(--muted)]">
          <img
            src="/mecoptera-logo.png"
            alt="Mecoptera"
            width={44}
            height={44}
            className="w-11 h-11 object-contain"
          />
          <span>{tx('Memuat sesi Mecoptera...', 'Loading Mecoptera session...')}</span>
        </div>
      </>
    );
  }

  if (!user) {
    return (
      <Suspense
        fallback={
          <>
            <GlacierSnowCanvas enabled={!reducedEffects} />
            <div className="min-h-dvh bg-transparent flex flex-col items-center justify-center gap-3 text-xs font-mono-tabular text-[var(--muted)]">
              <img
                src="/mecoptera-logo.png"
                alt="Mecoptera"
                width={44}
                height={44}
                className="w-11 h-11 object-contain"
              />
              <span>{tx('Memuat halaman masuk...', 'Loading sign-in...')}</span>
            </div>
          </>
        }
      >
        <LoginView
          theme={theme}
          onToggleTheme={handleToggleTheme}
          sessionNotice={sessionNotice}
          onDismissSessionNotice={() => setSessionNotice(null)}
          healthStatus={{
            status: healthQ.isError ? 'offline' : healthQ.isLoading ? 'checking' : 'online',
            sandboxMode: healthQ.data?.sandboxMode ?? false,
            stats: healthQ.data?.stats,
          }}
          onSuccess={() => {
            setSessionNotice(null);
            void qc.invalidateQueries({ queryKey: ['auth-me'] });
          }}
        />
      </Suspense>
    );
  }

  const isAdmin = user.role === 'admin';
  const sandboxMode = metaQ.data?.sandboxMode ?? healthQ.data?.sandboxMode ?? false;
  const workspaceIrisBaseUrl =
    workspace === 'soc'
      ? metaQ.data?.socIrisBaseUrl || metaQ.data?.irisBaseUrl
      : workspace === 'poc'
        ? metaQ.data?.pocIrisBaseUrl || ''
        : metaQ.data?.irisBaseUrl;
  const workspaceIrisApiVersion =
    workspace === 'soc'
      ? metaQ.data?.socIrisApiVersion
      : workspace === 'poc'
        ? metaQ.data?.pocIrisApiVersion
        : metaQ.data?.irisApiVersion;

  return (
    <>
      <GlacierSnowCanvas enabled={!reducedEffects} />
      <div className="min-h-dvh flex flex-col bg-transparent text-[var(--text)]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-lg focus:bg-[var(--primary-bg)] focus:text-[var(--primary-ink)] focus:text-xs focus:font-semibold"
      >
        Loncat ke konten utama
      </a>

      <Topbar
        theme={theme}
        onToggleTheme={handleToggleTheme}
        workspace={workspace}
        onSwitchWorkspace={setWorkspace}
        sandboxMode={sandboxMode}
        sidebarOpen={sidebarOpen}
        onToggleSidebar={() => setSidebarOpen((v) => !v)}
        user={user}
        onOpenAccount={() => setAccountModalOpen(true)}
        onOpenQuickSearch={() => setQuickSearchOpen(true)}
        onLogout={() => void handleLogout()}
        openRejectionCount={openRejections.length}
        rejectionBannerHidden={rejectionBannerHidden}
        onClickOpenRejections={handleReopenRejections}
      />

      <div className="flex-1 flex flex-col lg:flex-row">
        <Sidebar
          open={sidebarOpen}
          onCloseMobile={() => setSidebarOpen(false)}
          activeNav={activeNav}
          onSelectNav={(k) => {
            setActiveNav(k);
            if (window.innerWidth < 1024) setSidebarOpen(false);
          }}
          isAdmin={isAdmin}
          workspace={workspace}
          sseConnected={sseConnected}
        />

        <main id="main-content" data-tour="main-workspace" tabIndex={-1} className="flex-1 p-4 sm:p-5 lg:p-6 min-w-0 focus:outline-none">
          <div className="max-w-[1380px] mx-auto">
            <ErrorBoundary>
              <Suspense
                fallback={
                  <div className="py-12 text-center text-xs font-mono-tabular text-[var(--muted)]">
                    {tx('Memuat halaman...', 'Loading page...')}
                  </div>
                }
              >
                {activeNav === 'dedup' && (
                  <DeduplicationView
                    workspace={workspace}
                    isAdmin={isAdmin}
                    sseConnected={sseConnected}
                    activeBlock={route.dedupBlock ?? null}
                    activeCategory={route.dedupCategory}
                    initialPage={route.page}
                    onChangeRoute={({ block, category, page, replace }) =>
                      navigate('dedup', {
                        dedupBlock: block || undefined,
                        dedupCategory: block && category && category !== 'all' ? category : undefined,
                        page: block && page && page > 1 ? page : undefined,
                        replace,
                      })
                    }
                    onNavigateSettings={isAdmin ? () => navigate('settings', { tab: 'socfeed' }) : undefined}
                    onLoadToQueueForm={(items) => handleLoadDedupDrafts(items, workspace)}
                    onInspectRun={setInspectRunId}
                    onInspectIP={setInspectIP}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'queue' && (
                  <QueueView
                    workspace={workspace}
                    isAdmin={isAdmin}
                    sandboxMode={sandboxMode}
                    sseConnected={sseConnected}
                    onInspectRun={setInspectRunId}
                    onInspectIP={setInspectIP}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'history' && (
                  <HistoryView
                    workspace={workspace}
                    irisBaseUrl={workspaceIrisBaseUrl}
                    irisApiVersion={workspaceIrisApiVersion}
                    initialPage={route.page ?? 1}
                    activeReportId={route.reportId ?? null}
                    onChangePage={(p) =>
                      navigate('history', {
                        page: p > 1 ? p : undefined,
                      })
                    }
                    onSelectReport={(id) =>
                      navigate('history', {
                        reportId: id ?? undefined,
                        page: route.page && route.page > 1 ? route.page : undefined,
                      })
                    }
                    onInspectRun={(id) =>
                      navigate('history', {
                        inspectRunId: id,
                        page: route.page && route.page > 1 ? route.page : undefined,
                      })
                    }
                    onInspectIP={setInspectIP}
                    onOpenApproval={(approvalId) => navigate('approvals', { approvalId })}
                    onSendEmail={({ source, id }) => navigate('email', { emailSource: source, emailId: id })}
                    onRepeatCase={(meta) => void handleRepeatFromMeta(meta)}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'approvals' && (
                  <ApprovalView
                    workspace={workspace}
                    irisBaseUrl={workspaceIrisBaseUrl}
                    irisApiVersion={workspaceIrisApiVersion}
                    currentUserId={user.id}
                    initialApprovalId={route.approvalId}
                    initialPage={route.page ?? 1}
                    initialStatus={route.approvalStatus}
                    onSelectApprovalId={(id) =>
                      navigate('approvals', {
                        approvalId: id ?? undefined,
                        approvalStatus: route.approvalStatus,
                        page: route.page && route.page > 1 ? route.page : undefined,
                        replace: true,
                      })
                    }
                    onNavigateState={(next) => navigate('approvals', next)}
                    onInspectRun={setInspectRunId}
                    onInspectIP={setInspectIP}
                    onSendEmail={({ source, id }) => navigate('email', { emailSource: source, emailId: id })}
                    onRepeatCase={(meta) => void handleRepeatFromMeta(meta)}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'email' && (
                  <EmailSenderView
                    workspace={workspace}
                    initialSource={route.emailSource}
                    initialId={route.emailId}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'recommendations' && <RecommendationLibraryView onToast={pushToast} />}
                {activeNav === 'stats' && <StatsView workspace={workspace} />}
                {activeNav === 'wazuh' && (
                  <WazuhHitView
                    onNavigateSettings={isAdmin ? () => navigate('settings', { tab: 'wazuh' }) : undefined}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'actors' && (
                  <ActorSearchView
                    initialQuery={actorInitialQuery}
                    isAdmin={isAdmin}
                    onInspectRun={setInspectRunId}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'studio' && isAdmin && <StudioView onToast={pushToast} />}
                {activeNav === 'console' && (
                  <TroubleshootingView
                    isAdmin={isAdmin}
                    activeTab={route.tab}
                    onChangeTab={(t) => navigate('console', { tab: t })}
                    onInspectRun={setInspectRunId}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'settings' && isAdmin && (
                  <SettingsView
                    currentUserId={user.id}
                    sandboxMode={sandboxMode}
                    activeWorkspace={workspace}
                    isDark={theme === 'dark'}
                    reducedEffects={reducedEffects}
                    onToggleReducedEffects={handleToggleReducedEffects}
                    onSwitchWorkspace={setWorkspace}
                    activeTab={route.tab}
                    onChangeTab={(t) => navigate('settings', { tab: t })}
                    onToast={pushToast}
                  />
                )}
                {activeNav === 'about' && (
                  <AboutView
                    isAdmin={isAdmin}
                    workspace={workspace}
                    reducedEffects={reducedEffects}
                    onboardingState={onboardingState}
                    onNavigate={(key) => setActiveNav(key)}
                    onStartTutorial={() => setTutorialOpen(true)}
                  />
                )}
              </Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>

      <Suspense fallback={null}>
        {everOpenedRef.current.account && (
          <AccountModal
            open={accountModalOpen}
            onClose={() => setAccountModalOpen(false)}
            user={user}
            activeWorkspace={workspace}
            isDark={theme === 'dark'}
            reducedEffects={reducedEffects}
            onToggleReducedEffects={handleToggleReducedEffects}
            onSwitchWorkspace={setWorkspace}
            onUserRefreshed={() => void qc.invalidateQueries({ queryKey: ['auth-me'] })}
            onToast={pushToast}
          />
        )}

        {everOpenedRef.current.quick && (
          <LazyCommandPalette
            open={quickSearchOpen}
            onClose={() => setQuickSearchOpen(false)}
            isAdmin={isAdmin}
            onNavigate={setActiveNav}
            onLookupActor={(q) => {
              setActorInitialQuery(q);
              navigate('actors', { query: q });
            }}
          />
        )}

        {everOpenedRef.current.actor && (
          <ActorQuickDrawer ipQuery={inspectIP} onClose={() => setInspectIP(null)} />
        )}
      </Suspense>
      <Suspense fallback={null}>
        {isAuthenticated && prefsQ.isFetched && !onboardingState && !tutorialOpen && (
          <FirstTimeOnboardingModal
            open
            displayName={user.displayName}
            reducedEffects={reducedEffects}
            onStartTutorial={() => {
              setTutorialOpen(true);
            }}
            onReadAbout={() => {
              persistOnboarding({
                version: ONBOARDING_VERSION,
                status: 'read_about',
                updatedAt: new Date().toISOString(),
              });
              navigate('about');
            }}
            onDismiss={() => {
              persistOnboarding({
                version: ONBOARDING_VERSION,
                status: 'dismissed',
                updatedAt: new Date().toISOString(),
              });
            }}
          />
        )}
        {tutorialOpen && (
          <InteractiveTutorialOverlay
            open={tutorialOpen}
            isAdmin={isAdmin}
            activeNav={activeNav}
            reducedEffects={reducedEffects}
            onNavigate={(k) => setActiveNav(k)}
            onEnsureSidebarOpen={() => setSidebarOpen(true)}
            onComplete={({ quizScore, quizTotal }) => {
              persistOnboarding({
                version: ONBOARDING_VERSION,
                status: 'completed',
                quizScore,
                quizTotal,
                updatedAt: new Date().toISOString(),
              });
            }}
            onClose={() => {
              if (!onboardingStateRef.current) {
                persistOnboarding({
                  version: ONBOARDING_VERSION,
                  status: 'dismissed',
                  updatedAt: new Date().toISOString(),
                });
              }
              setTutorialOpen(false);
            }}
          />
        )}
      </Suspense>
      <Suspense fallback={null}>
        {everOpenedRef.current.run && (
          <RunInspectorDrawer
            runId={inspectRunId}
            onClose={() => {
              setInspectRunId(null);
              if (route.nav === 'history' && route.inspectRunId) {
                navigate('history', {
                  page: route.page && route.page > 1 ? route.page : undefined,
                  replace: true,
                });
              }
            }}
            onToast={pushToast}
          />
        )}
      </Suspense>
      <div className="fixed bottom-4 right-4 z-50 w-[390px] max-w-[calc(100vw-2rem)] flex flex-col gap-2.5 pointer-events-none">
        <RejectionBanner
          items={openRejections}
          dismissedTokens={dismissedRejectionSet}
          onDismissTokens={handleDismissRejections}
          onOpenApproval={(approvalId, ws) => {
            if (ws === 'asoc' || ws === 'soc' || ws === 'poc') setWorkspace(ws);
            navigate('approvals', { approvalId, approvalStatus: 'rejected' });
          }}
          onToast={pushToast}
        />
        <ToastStack
          embedded
          toasts={toasts}
          onDismiss={(id) => setToasts((prev) => prev.filter((x) => x.id !== id))}
        />
      </div>
    </div>
    </>
  );
}

export default App;
