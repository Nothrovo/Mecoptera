const DEFAULT_TIMEOUT_MS = 30_000;

export const SESSION_EXPIRED_EVENT = 'mecoptera:session-expired';
export const DEFAULT_SESSION_EXPIRED_MSG = 'Sesi berakhir, silakan login ulang';

export class APIError extends Error {
  status: number;
  code?: string;
  constructor(status: number, message: string, options?: ErrorOptions & { code?: string }) {
    super(message, options);
    this.status = status;
    this.code = options?.code;
  }
}

function createTimeoutSignal(timeoutMs: number, userSignal?: AbortSignal | null): { signal: AbortSignal; cleanup: () => void } {
  const hasNativeTimeout = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function';
  const hasNativeAny = typeof AbortSignal !== 'undefined' && typeof AbortSignal.any === 'function';

  if (hasNativeTimeout && (!userSignal || hasNativeAny)) {
    const tSig = AbortSignal.timeout(timeoutMs);
    return {
      signal: userSignal ? AbortSignal.any([userSignal, tSig]) : tSig,
      cleanup: () => {},
    };
  }

  const ctrl = new AbortController();
  const timer = window.setTimeout(() => {
    ctrl.abort(new DOMException(`Request timed out after ${timeoutMs}ms`, 'TimeoutError'));
  }, timeoutMs);
  const onAbort = () => ctrl.abort(userSignal?.reason);
  if (userSignal) {
    if (userSignal.aborted) {
      ctrl.abort(userSignal.reason);
    } else {
      userSignal.addEventListener('abort', onAbort, { once: true });
    }
  }
  return {
    signal: ctrl.signal,
    cleanup: () => {
      window.clearTimeout(timer);
      userSignal?.removeEventListener('abort', onAbort);
    },
  };
}

async function request<T>(path: string, init?: RequestInit & { timeoutMs?: number }): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: userSignal, ...restInit } = init ?? {};
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...((restInit.headers as Record<string, string>) ?? {}),
  };
  if (restInit.body && typeof restInit.body === 'string' && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const { signal, cleanup } = createTimeoutSignal(timeoutMs, userSignal);
  let res: Response;
  try {
    res = await fetch(path, {
      ...restInit,
      headers,
      credentials: 'include',
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'TimeoutError') {
      throw new APIError(408, 'Permintaan melebihi batas waktu (timeout)', { cause: err });
    }
    throw err;
  } finally {
    cleanup();
  }
  const text = await res.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) {
    const errObj = data as { error?: string; message?: string; code?: string };
    const message = errObj.error || errObj.message || `HTTP ${res.status}`;
    if (
      res.status === 401 &&
      errObj.code === 'session_expired' &&
      !path.startsWith('/api/auth/login')
    ) {
      window.dispatchEvent(
        new CustomEvent(SESSION_EXPIRED_EVENT, {
          detail: { message: errObj.error || DEFAULT_SESSION_EXPIRED_MSG },
        }),
      );
    }
    throw new APIError(res.status, message, { code: errObj.code });
  }
  return data as T;
}

// ---------- Types ----------

export interface AuthUser {
  id: string;
  username: string;
  displayName: string;
  role: 'admin' | 'analyst';
  isActive: boolean;
  hasAvatar: boolean;
  avatarUpdatedAt?: string;
  createdAt: string;
  updatedAt: string;
}

export function avatarUrlForUser(u?: { id?: string; userId?: string; hasAvatar?: boolean; avatarUpdatedAt?: string; avatarUrl?: string }): string | undefined {
  if (!u || !u.hasAvatar) return undefined;
  if (u.avatarUrl) return u.avatarUrl;
  const uid = u.id || u.userId;
  if (!uid) return undefined;
  const ver = u.avatarUpdatedAt ? encodeURIComponent(u.avatarUpdatedAt) : '1';
  return `/api/auth/avatar?userId=${encodeURIComponent(uid)}&v=${ver}`;
}

export interface GpuHostSummary {
  id: string;
  name: string;
  baseUrl: string;
  concurrencyLimit: number;
  isActive?: boolean;
  isDefault: boolean;
  autoFailover: boolean;
  fallbackGpuId?: string;
  queueStat?: {
    gpuId: string;
    active: number;
    waiting: number;
    concurrencyLimit: number;
  };
}

export interface WorkspaceSummary {
  workspace: string;
  displayName: string;
  caseIdMode: string;
  hasRepeating: boolean;
  tenantCount: number;
}

export interface AuthSessionInfo {
  keepSession: boolean;
  expiresAt: string;
  idleTimeoutSec: number;
  lastSeenAt?: string;
}

export interface HealthzStats {
  workspaces: number;
  pipelineStages: number;
  aiStages: number;
  activeGpuHosts: number;
}

export interface HealthzResponse {
  ok: boolean;
  service: string;
  db: string;
  sandboxMode: boolean;
  stats?: HealthzStats;
}

export interface MetaResponse {
  version: string;
  sandboxMode: boolean;
  neuropteraBaseUrl: string;
  ipIntelUrl: string;
  plecopteraApiUrl?: string;
  plecopteraAnalystEmail?: string;
  plecopteraLookupMode?: string;
  plecopteraIpSources?: string;
  plecopteraHashSources?: string;
  plecopteraCveSources?: string;
  plecopteraConfigured?: boolean;
  gotenbergUrl: string;
  irisBaseUrl: string;
  socIrisBaseUrl?: string;
  pocIrisBaseUrl?: string;
  irisApiVersion?: 'v2' | 'v3';
  socIrisApiVersion?: 'v2' | 'v3';
  pocIrisApiVersion?: 'v2' | 'v3';
  gpuHosts: GpuHostSummary[];
  workspaces: WorkspaceSummary[];
}

export interface PlecopteraProbeResult {
  ok: boolean;
  latencyMs: number;
  serviceStatus?: string;
  analystEmail?: string;
  analystRole?: string;
  activeProviders?: number;
  totalProviders?: number;
  error?: string;
}

export interface IrisProbeResult {
  ok: boolean;
  apiVersion: 'v2' | 'v3';
  irisVersion?: string;
  baseUrl: string;
  statusCode?: number;
  latencyMs: number;
  error?: string;
}

export interface CounterSnapshot {
  workspace: string;
  lastIrisCaseId: string;
  ticketsByTenant: Record<string, string>;
  tenants: string[];
  updatedAt: string;
  updatedBy: string;
}

export interface QueueFailsafeState {
  haltOnFailure: boolean;
  halted: boolean;
  haltedAt?: string;
  haltedByRunId?: string;
  haltedTicket?: string;
  haltedTenant?: string;
  haltedReason?: string;
  pausedBy?: string;
}

export interface PipelineRunSummary {
  id: string;
  workspace: 'asoc' | 'soc' | 'poc';
  mode: 'reporting' | 'repeating';
  tenant: string;
  ticketNumber: string;
  irisCaseId: string;
  caseName?: string;
  classification?: string;
  severity?: string;
  gpuHostId: string;
  status: string;
  currentStep: string;
  sourceEngine?: 'mecoptera' | 'diptera' | string;
  isDryRun: boolean;
  errorSummary?: string;
  stageModelsSnapshot?: Record<string, unknown>;
  createdByUserId?: string;
  createdByName?: string;
  createdAt: string;
  startedAt?: string;
  approvalReadyAt?: string;
  completedAt?: string;
  toApprovalMs?: number;
  totalDurationMs?: number;
  updatedAt: string;
}

export interface EnqueueItemOutcome {
  index: number;
  clientId?: string;
  status: 'queued' | 'skipped' | 'error' | 'duplicate_warning';
  runId?: string;
  ticketNumber?: string;
  gpuHostId?: string;
  reason?: string;
  error?: string;
  duplicateRunId?: string;
  duplicateCreatedBy?: string;
  duplicateCreatedAt?: string;
}

export interface EnqueueBatchResult {
  ok: boolean;
  enqueuedCount: number;
  skippedCount: number;
  duplicateCount: number;
  failedCount: number;
  items: EnqueueItemOutcome[];
}

export interface AiPresetItem {
  id: string;
  name: string;
  gpuHostId: string;
  description: string;
  stages: Record<
    string,
    {
      enabled: boolean;
      model: string;
      temperature: number;
      numCtx: number;
      numPredict?: number;
      jsonMode?: boolean;
      stripThinkTags?: boolean;
      think?: boolean;
    }
  >;
  isDefault: boolean;
}

export interface ModelDiscoveryResult {
  gpuId: string;
  baseUrl: string;
  reachable: boolean;
  models: string[];
  loadedVram: string[];
  error?: string;
}

export interface StepLogItem {
  id: number;
  stepKey: string;
  attempt: number;
  status: string;
  durationMs: number;
  gpuUsed?: string;
  modelUsed?: string;
  tokensPerSec?: number;
  input?: Record<string, unknown>;
  promptSent?: string;
  rawOutput?: string;
  hasInput?: boolean;
  hasPrompt?: boolean;
  hasOutput?: boolean;
  isFallback?: boolean;
  errorMessage?: string;
  createdAt: string;
}

export interface DeliveryChannelState {
  id: number;
  runId: string;
  channel: string;
  status: string;
  idempotencyKey: string;
  attemptCount: number;
  externalRef?: string;
  lastError?: string;
  updatedAt: string;
}

export interface RankedIPIndicator {
  ip: string;
  hits?: number;
  abuseScore?: number;
  country?: string;
  isExternal?: boolean;
  isTarget?: boolean;
  reputation?: string;
}

export interface HistoryEntry {
  id: string;
  workspace: string;
  mode: string;
  tenant?: string;
  ticketNumber?: string;
  irisCaseId?: string;
  caseName?: string;
  severity?: string;
  status?: string;
  createdByUserId?: string;
  createdByName?: string;
  reviewedByName?: string;
  approvalStatus?: string;
  sourceEngine?: 'mecoptera' | 'diptera' | string;
  hasRawLog?: boolean;
  matchSnippet?: string;
  data: {
    reportMarkdown?: string;
    markdown?: string;
    reportClassification?: string;
    classification?: string;
    lockedClassification?: string;
    sourceIps?: string[];
    ipIndicators?: RankedIPIndicator[];
    gpuHostId?: string;
    hasReport?: boolean;
    warnings?: string[];
    [key: string]: unknown;
  };
  submittedAt?: string;
  approvalReadyAt?: string;
  completedAt?: string;
  toApprovalMs?: number;
  totalDurationMs?: number;
  createdAt: string;
  updatedAt: string;
}

export interface RejectionItem {
  id: string;
  workspace: string;
  status: string;
  approvalId?: string;
  jobId?: string;
  irisCaseId?: string;
  caseName?: string;
  tenant?: string;
  decidedBy?: string;
  completedByName?: string;
  data: {
    reason?: string;
    severity?: string;
    [key: string]: unknown;
  };
  createdAt: string;
  updatedAt: string;
}

export interface ApprovalItem {
  id: string;
  workspace: string;
  status: string;
  jobId?: string;
  irisCaseId?: string;
  caseName?: string;
  tenant?: string;
  severity?: string;
  createdByUserId?: string;
  createdByName?: string;
  decidedByUserId?: string;
  decidedBy?: string;
  decidedAt?: string;
  decision?: string;
  reason?: string;
  deadlineAt?: string;
  expiredAt?: string;
  revisionCount: number;
  sourceEngine?: 'mecoptera' | 'diptera' | string;
  data: {
    reportMarkdown?: string;
    classification?: string;
    lockedClassification?: string;
    ticketNumber?: string;
    previousMarkdown?: string;
    lastRevisionReason?: string;
    lastRevisedBy?: string;
    gpuHostId?: string;
    hasReport?: boolean;
    sourceIps?: string[];
    ipIndicators?: RankedIPIndicator[];
    [key: string]: unknown;
  };
  deliveryChannels?: DeliveryChannelState[];
  submittedAt?: string;
  approvalReadyAt?: string;
  completedAt?: string;
  toApprovalMs?: number;
  totalDurationMs?: number;
  createdAt: string;
  updatedAt: string;
}

export interface ApprovalListResult {
  items: ApprovalItem[];
  total: number;
  limit?: number;
  offset?: number;
  counts: {
    pending: number;
    approved: number;
    rejected: number;
    expired: number;
    cancelled?: number;
  };
}

export interface RunDetailResponse {
  run: PipelineRunSummary & {
    rawAlert?: string;
    reportMarkdown?: string;
    hasRawAlert?: boolean;
    hasReport?: boolean;
    reviewWaitMs?: number;
    deliveryMs?: number;
    parsedContext?: Record<string, unknown>;
  };
  steps: StepLogItem[];
  deliveryChannels: DeliveryChannelState[];
  approval?: ApprovalItem | null;
  failsafe?: QueueFailsafeState;
}

export interface ActorSearchResponse {
  query: string;
  normalized: string;
  queryType: 'ipv4' | 'ipv6' | 'cidr';
  neuropteraUrl?: string;
  intel?: {
    ip: string;
    isPrivate: boolean;
    score: number;
    country: string;
    asn: string;
    isp: string;
    reputationSource: string;
    cacheHit: boolean;
    verdict?: string;
    confidence?: number;
    isAllowlisted?: boolean;
    sourcesUsed?: string[];
    tags?: string[];
    openPorts?: number[];
    isTor?: boolean;
    isScanner?: boolean;
    providerFeeds?: Record<
      string,
      {
        status: string;
        verdictHint?: string;
        summary?: string;
        fields?: Record<string, unknown>;
      }
    >;
    attackTypes?: string[];
    mitreTactics?: string[];
    targetHosts?: string[];
    endpointsTargeted?: string[];
    httpMethodsUsed?: string[];
    totalAlertCount?: number;
    firstSeen?: string;
    lastSeen?: string;
  };
  summary: {
    totalMatches: number;
    uniqueCases: number;
    tenantsSeen: string[];
    firstSeenAt?: string;
    lastSeenAt?: string;
    classifications: Record<string, number>;
    severities: Record<string, number>;
  };
  analytics?: {
    targetTenants: Array<{ tenant: string; count: number; pct: number }>;
    targetHosts: string[];
    endpointsTargeted: string[];
    attackTactics: Array<{ name: string; count: number }>;
    topRules: Array<{ name: string; count: number }>;
    timeline: Array<{ date: string; count: number }>;
    intentSummary: string;
  };
  matches: Array<{
    indicatorId: number;
    ipAddress: string;
    subnet24?: string;
    historyEntryId?: string;
    runId?: string;
    irisCaseId?: string;
    caseName?: string;
    ticketNumber?: string;
    workspace: string;
    tenant?: string;
    classification?: string;
    severity?: string;
    ruleDescription?: string;
    seenAt: string;
  }>;
}

export interface ActorBatchSearchItem {
  query: string;
  normalized: string;
  queryType: 'ipv4' | 'ipv6' | 'cidr';
  neuropteraUrl?: string;
  intel?: ActorSearchResponse['intel'];
  uniqueCases: number;
  totalMatches: number;
  tenantsSeen: string[];
  dominantSeverity?: string;
  dominantClassification?: string;
  lastSeenAt?: string;
}

export interface ActorBatchSearchResponse {
  totalInput: number;
  truncatedCount: number;
  totals: {
    totalTargets: number;
    maliciousCount: number;
    seenInDipteraCount: number;
    totalUniqueCases: number;
  };
  items: ActorBatchSearchItem[];
}

export interface StatsUserRow {
  userId: string;
  username: string;
  displayName: string;
  role: string;
  hasAvatar: boolean;
  avatarUrl?: string;
  alertsSubmitted: number;
  casesCreated: number;
  reviewsCompleted: number;
  avgReviewDurationMs: number;
  streak: {
    todayKey: string;
    currentStreak: number;
    bestStreak: number;
    bestComputed?: number;
    bestStart?: string;
    bestEnd?: string;
    streakStatus: string;
    weekStrip: Array<{
      dateKey: string;
      label: string;
      isWeekend: boolean;
      isToday: boolean;
      isFuture: boolean;
      active: boolean;
    }>;
  };
}

export interface StatsPeriodCounters {
  alertsSubmitted: number;
  casesCreated: number;
  reviewsCompleted: number;
  avgReviewDurationMs: number;
}

export interface StatsResponse {
  period: string;
  todayKey: string;
  sinceKey: string;
  totals: {
    alertsSubmitted: number;
    casesCreated: number;
    reviewsCompleted: number;
  };
  personal?: {
    user: StatsUserRow;
    periods: Record<'today' | 'week' | 'month' | 'year', StatsPeriodCounters>;
    streak: StatsUserRow['streak'];
  } | null;
  users: StatsUserRow[];
  recentActivities?: Array<{
    id: string;
    type: string;
    workspace: string;
    tenant?: string;
    actorName?: string;
    summary: string;
    ticketNumber?: string;
    irisCaseId?: string;
    createdAt: string;
  }>;
}

export interface WazuhTenantIndexer {
  id: string;
  name: string;
  pattern: string;
}

export interface WazuhTenantGroup {
  id: string;
  name: string;
  tenantIds: string[];
}

export interface WazuhConfig {
  indexerUrl: string;
  username: string;
  password?: string;
  clearPassword?: boolean;
  hasPassword?: boolean;
  indexPattern: string;
  verifyTls: boolean;
  tenantIndexers: WazuhTenantIndexer[];
  tenantGroups?: WazuhTenantGroup[];
}

export interface WazuhHitsResponse {
  ok: boolean;
  total: number;
  severitySummary: string;
  selectionMode?: string;
  groupName?: string;
  tenants: Array<{
    id: string;
    name: string;
    pattern: string;
    count: number;
    error?: string;
  }>;
  bySeverity?: {
    low: number;
    medium: number;
    high: number;
    critical: number;
  };
  topAgents?: Array<{ key: string; label?: string; count: number }>;
  topRules?: Array<{ key: string; label?: string; count: number }>;
  formattedFull?: string;
  formattedShort?: string;
  queriedAt?: string;
}

export type SheetSortOrder = 'ASCENDING' | 'DESCENDING' | 'NONE';
export type DriveReportFormat = 'gdoc' | 'pdf' | 'docx' | 'markdown';

export interface SheetColumnConfig {
  id: string;
  header: string;
  source: string;
  template?: string;
}

export interface DriveStorageConfig {
  defaultReportFolderId?: string;
  defaultRawFolderId?: string;
  reportFormat?: DriveReportFormat;
  reportFileNameTemplate?: string;
  rawFileNameTemplate?: string;
}

export interface WorkspaceSheetConfig {
  spreadsheetId?: string;
  sheetName?: string;
  columns?: Array<SheetColumnConfig | string>;
  sortColumnIndex?: number | null;
  sortOrder?: SheetSortOrder;
  driveConfig?: DriveStorageConfig;
}

export interface StudioOverviewResponse {
  gpuHosts: GpuHostSummary[];
  aiPresets: AiPresetItem[];
  workspaceProfiles: Array<{
    workspace: string;
    displayName: string;
    caseIdMode: string;
    hasRepeating: boolean;
    headerTemplateKey: string;
    tenants: Array<{
      key: string;
      label: string;
      irisCustomerId: number;
      gdocFolderId: string;
      rawFolderId: string;
      emails?: string[];
    }>;
    deliveryDefaults: Record<string, boolean>;
    sheetConfig: WorkspaceSheetConfig;
  }>;
  pipelineConfigs: {
    runtime?: {
      sandboxMode?: boolean;
      approvalDeadlineWib?: string;
      autoRetentionEnabled?: boolean;
      stepPayloadRetentionDays?: number;
      rawAlertRetentionDays?: number;
      retentionSweepHours?: number;
      ipIntelUrl?: string;
      neuropteraBaseUrl?: string;
      neuropetraBaseUrl?: string;
      plecopteraApiUrl?: string;
      plecopteraAnalystEmail?: string;
      plecopteraLookupMode?: string;
      plecopteraIpSources?: string;
      plecopteraHashSources?: string;
      plecopteraCveSources?: string;
      gotenbergUrl?: string;
      irisBaseUrl?: string;
      irisVerifyTls?: boolean;
      socIrisBaseUrl?: string;
      socIrisVerifyTls?: boolean;
      pocIrisBaseUrl?: string;
      pocIrisVerifyTls?: boolean;
    };
    stages?: Array<{ key: string; label: string; enabled: boolean; order?: number }>;
    delivery_channels?: Array<{ key: string; label: string; enabled: boolean; order: number }>;
    wazuh_config?: WazuhConfig;
  };
  promptTemplates: Array<{
    key: string;
    title: string;
    category: string;
    currentVersion: number;
    content: string;
    variables: string[];
    updatedBy?: string;
    updatedAt?: string;
  }>;
}

export interface PromptVersionItem {
  id: number;
  templateKey: string;
  versionNum: number;
  content: string;
  changeNote?: string;
  updatedBy?: string;
  createdAt: string;
}

export interface HealthMatrixResponse {
  checkedAt: string;
  overall: string;
  services: Array<{
    service: string;
    label: string;
    category: string;
    status: string;
    latencyMs: number;
    target?: string;
    details?: string;
  }>;
}

export interface AuditEntry {
  id: number;
  actorId?: string;
  actorName?: string;
  actorType: string;
  action: string;
  resourceType: string;
  resourceId?: string;
  before?: Record<string, unknown>;
  after?: Record<string, unknown>;
  reason?: string;
  ipAddress?: string;
  createdAt: string;
}

export interface GoogleOAuthStatus {
  configured: boolean;
  connected: boolean;
  hasRefresh: boolean;
  accountEmail?: string;
  redirectUri?: string;
  expiresAt?: string;
}

// ---------- Public ----------

export const fetchHealthz = () => request<HealthzResponse>('/healthz');
export const fetchMeta = () => request<MetaResponse>('/api/v3/meta');

// ---------- Auth ----------

export const getAuthMe = (opts?: { passive?: boolean }) =>
  request<{ ok: boolean; authEnabled: boolean; user?: AuthUser; session?: AuthSessionInfo | null }>(
    opts?.passive ? '/api/auth/me?passive=1' : '/api/auth/me',
  );

export interface UserOnboardingState {
  version: number;
  status: 'completed' | 'dismissed' | 'read_about';
  quizScore?: number;
  quizTotal?: number;
  updatedAt: string;
}

export interface UserUIPreferencesPayload {
  workspaceThemes?: unknown;
  reducedEffects?: boolean;
  onboarding?: UserOnboardingState;
}

export const getUIPreferences = () =>
  request<{ ok: boolean; userId: string; preferences: UserUIPreferencesPayload }>('/api/auth/preferences');

export const saveUIPreferences = (preferences: UserUIPreferencesPayload) =>
  request<{ ok: boolean; userId: string; preferences: UserUIPreferencesPayload }>('/api/auth/preferences', {
    method: 'PUT',
    body: JSON.stringify({ preferences }),
  });
export const login = (username: string, password: string, keepSession = false) =>
  request<{ ok: boolean; user: AuthUser; expiresAt?: string; session?: AuthSessionInfo }>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password, keepSession }),
  });
export const logout = () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
export interface UserDirectoryItem {
  id: string;
  username: string;
  displayName: string;
  role: string;
  hasAvatar: boolean;
  avatarUpdatedAt?: string;
}

export const listUserDirectory = () => request<{ ok: boolean; users: UserDirectoryItem[] }>('/api/users/directory');
export const changePassword = (currentPassword: string, newPassword: string) =>
  request<{ ok: boolean }>('/api/auth/password', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  });
export const uploadAvatar = (dataUrl: string) =>
  request<{ ok: boolean }>('/api/auth/avatar', {
    method: 'PUT',
    body: JSON.stringify({ data: dataUrl }),
  });
export const deleteAvatar = () => request<{ ok: boolean }>('/api/auth/avatar', { method: 'DELETE' });

// ---------- Counters & Queue ----------

export const getCounters = (workspace = 'all') =>
  request<Record<string, CounterSnapshot> | CounterSnapshot>(`/api/counters?workspace=${encodeURIComponent(workspace)}`);
export const reserveCounter = (workspace: string, tenant: string, reserveIrisCase = false) =>
  request<{ reservedTicket?: string; reservedCaseId?: string; counters: CounterSnapshot }>('/api/counters/reserve', {
    method: 'POST',
    body: JSON.stringify({
      workspace,
      tenant,
      wantTicket: true,
      wantCaseId: reserveIrisCase,
    }),
  });
export const syncCounters = (payload: {
  workspace: string;
  lastIrisCaseId?: string;
  ticketsByTenant?: Record<string, string>;
  tenants?: string[];
}) => request<CounterSnapshot>('/api/counters/sync', { method: 'POST', body: JSON.stringify(payload) });

export const listQueue = (workspace = 'all') =>
  request<{ items: PipelineRunSummary[]; count: number; failsafe?: QueueFailsafeState }>(
    `/api/queue?workspace=${encodeURIComponent(workspace)}&limit=150`,
  );
export const enqueueBatch = (payload: {
  workspace: string;
  gpuProfile: string;
  autoNumber?: boolean;
  isDryRun?: boolean;
  jobs: Array<Record<string, unknown>>;
}) => request<EnqueueBatchResult>('/api/queue/enqueue', { method: 'POST', body: JSON.stringify(payload) });
export const resumeQueue = () =>
  request<{ ok: boolean; failsafe: QueueFailsafeState }>('/api/queue/resume', { method: 'POST', body: JSON.stringify({}) });
export const pauseQueue = (reason = '') =>
  request<{ ok: boolean; failsafe: QueueFailsafeState }>('/api/queue/pause', {
    method: 'POST',
    body: JSON.stringify({ reason }),
  });
export const setQueueFailsafe = (haltOnFailure: boolean) =>
  request<{ ok: boolean; failsafe: QueueFailsafeState }>('/api/queue/failsafe', {
    method: 'PUT',
    body: JSON.stringify({ haltOnFailure }),
  });
export interface CancelledRunDraft {
  id: string;
  workspace: string;
  mode: string;
  gpuHostId: string;
  tenant: string;
  ticketNumber: string;
  irisCaseId: string;
  rawAlert: string;
  repeatOptions?: Record<string, unknown>;
  isDryRun: boolean;
}

export const cancelRun = (id: string) =>
  request<{ ok: boolean; draft?: CancelledRunDraft }>(`/api/queue/${id}/cancel`, { method: 'POST' });
export const retryRun = (id: string) => request<{ ok: boolean }>(`/api/queue/${id}/retry`, { method: 'POST' });
export const dismissQueueRun = (id: string) =>
  request<{ ok: boolean }>(`/api/queue/${id}/dismiss`, { method: 'POST' });
export const purgeQueue = (workspace: string, confirmPhrase: string) =>
  request<{ ok: boolean; deleted: number }>('/api/queue/purge', {
    method: 'POST',
    body: JSON.stringify({ workspace, confirmPhrase }),
  });

export interface RetryStepPayload {
  stepKey?: string;
  resumeQueue?: boolean;
  restartFromBeginning?: boolean;
  overrideRawAlert?: string;
  overridePrompt?: string;
  overrideIrisCaseId?: string;
  overrideStageConfig?: {
    model?: string;
    numCtx?: number;
    numPredict?: number;
    temperature?: number;
    gpuHostId?: string;
  };
}

export interface RetryStepResponse {
  ok: boolean;
  result?: {
    runId: string;
    retriedStep: string;
    status: string;
    resumedDirectly: boolean;
    queueResumed: boolean;
  };
}

export const getRunDetail = (id: string, opts?: { lite?: boolean }) =>
  request<RunDetailResponse>(`/api/runs/${encodeURIComponent(id)}${opts?.lite ? '?lite=1' : ''}`);
export const getRunSteps = (id: string) => request<{ runId: string; items: StepLogItem[] }>(`/api/runs/${id}/steps`);
export const getRunStepDetail = (runId: string, stepId: number) =>
  request<StepLogItem & { rawAlert?: string }>(
    `/api/runs/${encodeURIComponent(runId)}/steps/${encodeURIComponent(String(stepId))}`,
  );
export const retryRunStep = (id: string, payload: string | RetryStepPayload = '') => {
  const body: RetryStepPayload = typeof payload === 'string' ? { stepKey: payload } : payload;
  return request<RetryStepResponse>(`/api/runs/${id}/retry-step`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
};
export const getRunDelivery = (id: string) =>
  request<{ runId: string; items: DeliveryChannelState[] }>(`/api/runs/${id}/delivery`);
export const retryDeliveryChannel = (runId: string, channel: string, force = false) =>
  request<{
    ok: boolean;
    channel?: { channel: string; status: string; externalRef?: string; error?: string; durationMs?: number };
  }>(`/api/runs/${runId}/delivery/${encodeURIComponent(channel)}/retry`, {
    method: 'POST',
    body: JSON.stringify({ force }),
    timeoutMs: 120_000,
  });
export const retryAllDeliveryChannels = (runId: string, force = false) =>
  request<{
    ok: boolean;
    channels?: Array<{ channel: string; status: string; externalRef?: string; error?: string; durationMs?: number }>;
  }>(`/api/runs/${runId}/delivery/retry-all`, {
    method: 'POST',
    body: JSON.stringify({ force }),
    timeoutMs: 120_000,
  });

// ---------- GPUs & Presets ----------

export const listGPUs = () => request<{ items: GpuHostSummary[] }>('/api/gpus');
export const discoverGPUModels = (gpuId: string) =>
  request<ModelDiscoveryResult>(`/api/gpus/${encodeURIComponent(gpuId)}/models`);
export const listPresets = () => request<{ items: AiPresetItem[] }>('/api/presets');

// ---------- History & Rejections ----------

export const listHistory = (
  params: {
    workspace?: string;
    tenant?: string;
    mode?: string;
    creator?: string;
    q?: string;
    from?: string;
    to?: string;
    limit?: number;
    offset?: number;
    summary?: boolean;
    includeBody?: boolean;
  } = {},
) => {
  const sp = new URLSearchParams();
  if (params.workspace) sp.set('workspace', params.workspace);
  if (params.tenant) sp.set('tenant', params.tenant);
  if (params.mode && params.mode !== 'all') sp.set('mode', params.mode);
  if (params.creator) sp.set('creator', params.creator);
  if (params.q) sp.set('q', params.q);
  if (params.from) sp.set('from', params.from);
  if (params.to) sp.set('to', params.to);
  if (params.summary) sp.set('summary', '1');
  if (params.includeBody === false) sp.set('includeBody', '0');
  else if (params.includeBody === true) sp.set('includeBody', '1');
  sp.set('limit', String(params.limit ?? 10));
  sp.set('offset', String(params.offset ?? 0));
  return request<{ items: HistoryEntry[]; total: number; limit: number; offset: number }>(`/api/history?${sp.toString()}`);
};
export const getHistory = (id: string) => request<HistoryEntry>(`/api/history/${id}`);
export const getHistoryRawLog = (id: string) => request<{ ok: boolean; rawLog: string }>(`/api/history/${encodeURIComponent(id)}/log`);
export const deleteHistory = (id: string) => request<{ ok: boolean }>(`/api/history/${id}`, { method: 'DELETE' });
export const listRejections = (status = 'open') =>
  request<{ items: RejectionItem[] }>(`/api/rejections?status=${encodeURIComponent(status)}`);
export const completeRejection = (id: string) =>
  request<{ ok: boolean }>(`/api/rejections/${id}/complete`, { method: 'POST', body: JSON.stringify({}) });

// ---------- Approvals ----------

export const listApprovals = (
  params: {
    workspace?: string;
    status?: string;
    q?: string;
    tenant?: string;
    severity?: string;
    classification?: string;
    creator?: string;
    from?: string;
    to?: string;
    sortBy?: 'time' | 'case' | 'severity';
    sortDir?: 'desc' | 'asc';
    limit?: number;
    offset?: number;
    summary?: boolean;
  } = {},
) => {
  const sp = new URLSearchParams();
  if (params.workspace) sp.set('workspace', params.workspace);
  if (params.status) sp.set('status', params.status);
  if (params.q) sp.set('q', params.q);
  if (params.tenant && params.tenant !== 'all') sp.set('tenant', params.tenant);
  if (params.severity && params.severity !== 'all') sp.set('severity', params.severity);
  if (params.classification && params.classification !== 'all') sp.set('classification', params.classification);
  if (params.creator && params.creator !== 'all') sp.set('creator', params.creator);
  if (params.from) sp.set('from', params.from);
  if (params.to) sp.set('to', params.to);
  if (params.sortBy) sp.set('sortBy', params.sortBy);
  if (params.sortDir) sp.set('sortDir', params.sortDir);
  if (params.summary) sp.set('summary', '1');
  sp.set('limit', String(params.limit ?? 10));
  sp.set('offset', String(params.offset ?? 0));
  return request<ApprovalListResult>(`/api/approvals?${sp.toString()}`);
};
export const syncApprovalClassification = (id: string, payload: { classification?: string; severity?: string }) =>
  request<{ ok: boolean; approval: ApprovalItem }>(`/api/approvals/${encodeURIComponent(id)}/classification`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
export const getApproval = (id: string) =>
  request<{ ok: boolean; approval: ApprovalItem }>(`/api/approvals/${encodeURIComponent(id)}`);
export const updateApprovalInline = (
  id: string,
  payload: { reportMarkdown?: string; classification?: string; severity?: string },
) =>
  request<{ ok: boolean; approval: ApprovalItem }>(`/api/approvals/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
export const decideApproval = (
  id: string,
  payload: {
    decision: 'approve' | 'reject' | 'revise';
    reason?: string;
    reviseWithAi?: boolean;
    sections?: string[];
    gpuHostId?: string;
    model?: string;
    sync?: boolean;
    injectedRecommendations?: string[];
    recommendationIds?: string[];
  },
) =>
  request<{ ok: boolean; approval: ApprovalItem }>(`/api/approvals/${encodeURIComponent(id)}/decide`, {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 300_000,
  });

export const reportPdfUrl = (source: 'approval' | 'history' | 'run', id: string, download = false) =>
  `/api/reports/${encodeURIComponent(source)}/${encodeURIComponent(id)}/pdf${download ? '?download=1' : ''}`;
export const reportDocxUrl = (source: 'approval' | 'history' | 'run', id: string) =>
  `/api/reports/${encodeURIComponent(source)}/${encodeURIComponent(id)}/docx`;
export const checkApprovalDeadlines = () =>
  request<{ ok: boolean; result: { checked: number; expired: number } }>(
    '/api/approvals/check-deadlines',
    { method: 'POST', body: JSON.stringify({}) },
  );
export const deleteApproval = (id: string, confirmPhrase: string) =>
  request<{ ok: boolean; cancelledRun?: boolean; irisDeleted?: boolean; irisPreserved?: boolean }>(
    `/api/approvals/${encodeURIComponent(id)}`,
    { method: 'DELETE', body: JSON.stringify({ confirmPhrase }) },
  );
export const cancelApproval = (id: string, confirmPhrase: string) =>
  request<{ ok: boolean; status?: string; alreadyCancelled?: boolean; cancelledRun?: boolean; irisPreserved?: boolean; deliverySkipped?: boolean }>(
    `/api/approvals/${encodeURIComponent(id)}/cancel`,
    { method: 'POST', body: JSON.stringify({ confirmPhrase }) },
  );
export const reopenApproval = (id: string, reason = '') =>
  request<{
    ok: boolean;
    approval: ApprovalItem;
    irisReopened?: boolean;
    irisWarning?: string;
    deliveryReset?: boolean;
    previousStatus?: string;
    alreadyPending?: boolean;
  }>(`/api/approvals/${encodeURIComponent(id)}/reopen`, {
    method: 'POST',
    body: JSON.stringify({ reason }),
  });
export const purgeApprovals = (payload: { workspace?: string; status?: string; confirmPhrase: string }) =>
  request<{
    ok: boolean;
    result: { deletedCount: number; irisDeletedCount: number; irisPreservedCount: number; cancelledRuns: number };
  }>('/api/approvals/purge', { method: 'POST', body: JSON.stringify(payload), timeoutMs: 120_000 });

// ---------- Manual Email Sender ----------

export interface EmailRecipientsResponse {
  ok: boolean;
  workspace: string;
  tenant: string;
  defaultEmails: string[];
  source: 'workspace_profile' | 'smtp_config' | 'iris_contacts' | 'sandbox' | 'none' | string;
  smtpConfigured: boolean;
}

export interface EmailPreviewResponse {
  ok: boolean;
  preview: {
    to: string[];
    cc: string[];
    recipientMode: 'tenant_default' | 'custom_override' | string;
    defaultEmails: string[];
    defaultSource: string;
    smtpConfigured: boolean;
    subject: string;
    htmlBody: string;
    pdfFilename: string;
    caseTenant: string;
    targetTenant: string;
    crossTenant: boolean;
    isFalsePositive: boolean;
    notApproved: boolean;
    sandboxMode: boolean;
  };
}

export interface ManualEmailSendPayload {
  workspace: string;
  sourceType: 'history' | 'approval' | 'run';
  sourceId: string;
  targetTenant: string;
  customTo?: string[];
  cc?: string[];
  subject: string;
  introNote?: string;
  notifyTelegram: boolean;
}

export interface ManualEmailDispatch {
  id: string;
  workspace: string;
  sourceType: 'history' | 'approval' | 'run' | string;
  sourceId: string;
  runId?: string;
  irisCaseId?: string;
  ticketNumber?: string;
  caseName?: string;
  caseTenant?: string;
  targetTenant?: string;
  recipientMode: 'tenant_default' | 'custom_override' | string;
  toEmails: string[];
  ccEmails: string[];
  subject: string;
  introNote?: string;
  notifyTelegram: boolean;
  status: 'sent' | 'failed' | 'sandbox_simulated' | string;
  externalRef?: string;
  errorMessage?: string;
  sentByUserId?: string;
  sentByName?: string;
  createdAt: string;
  updatedAt: string;
}

export interface ManualEmailHistoryResponse {
  ok: boolean;
  items: ManualEmailDispatch[];
  total: number;
  limit: number;
  offset: number;
}

export const getEmailDefaultRecipients = (params: { workspace: string; tenant: string; irisCaseId?: string }) => {
  const sp = new URLSearchParams({
    workspace: params.workspace,
    tenant: params.tenant,
  });
  if (params.irisCaseId) sp.set('irisCaseId', params.irisCaseId);
  return request<EmailRecipientsResponse>(`/api/email/recipients?${sp.toString()}`);
};

export const previewManualEmail = (payload: Omit<ManualEmailSendPayload, 'notifyTelegram'>) =>
  request<EmailPreviewResponse>('/api/email/preview', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

export const sendManualEmail = (payload: ManualEmailSendPayload) =>
  request<{ ok: boolean; dispatch: ManualEmailDispatch; error?: string; message?: string }>('/api/email/send', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 180_000,
  });

export const listManualEmails = (params: { workspace?: string; q?: string; limit?: number; offset?: number }) => {
  const sp = new URLSearchParams();
  if (params.workspace) sp.set('workspace', params.workspace);
  if (params.q) sp.set('q', params.q);
  if (params.limit) sp.set('limit', String(params.limit));
  if (params.offset !== undefined) sp.set('offset', String(params.offset));
  return request<ManualEmailHistoryResponse>(`/api/email/history?${sp.toString()}`);
};

export const retryManualEmail = (id: string) =>
  request<{ ok: boolean; dispatch: ManualEmailDispatch; error?: string; message?: string }>(
    `/api/email/history/${encodeURIComponent(id)}/retry`,
    { method: 'POST', body: JSON.stringify({}), timeoutMs: 180_000 },
  );

// ---------- Actor Search ----------

export const searchActor = (params: { q: string; workspace?: string; tenant?: string; refresh?: boolean }) => {
  const sp = new URLSearchParams({ q: params.q });
  if (params.workspace && params.workspace !== 'all') sp.set('workspace', params.workspace);
  if (params.tenant && params.tenant !== 'all') sp.set('tenant', params.tenant);
  if (params.refresh) sp.set('refresh', '1');
  return request<ActorSearchResponse>(`/api/actors/search?${sp.toString()}`);
};
export const searchActorsBatch = (params: { raw: string; workspace?: string; tenant?: string }) =>
  request<ActorBatchSearchResponse>('/api/actors/search-batch', {
    method: 'POST',
    body: JSON.stringify({
      raw: params.raw,
      workspace: params.workspace && params.workspace !== 'all' ? params.workspace : '',
      tenant: params.tenant && params.tenant !== 'all' ? params.tenant : '',
    }),
    timeoutMs: 120_000,
  });
export const backfillActors = () =>
  request<{ ok: boolean; result: { scannedHistory: number; insertedIndicators: number; skippedExisting: number } }>(
    '/api/actors/backfill',
    { method: 'POST', body: JSON.stringify({}), timeoutMs: 120_000 },
  );

// ---------- Stats & Wazuh ----------

export const getStats = (workspace = 'all', period = 'week') =>
  request<StatsResponse>(`/api/stats?workspace=${encodeURIComponent(workspace)}&period=${encodeURIComponent(period)}`);
export const getWazuhConfig = () => request<{ ok: boolean; config: WazuhConfig }>('/api/wazuh/config');
export const saveWazuhConfig = (cfg: WazuhConfig) =>
  request<{ ok: boolean; config: WazuhConfig }>('/api/wazuh/config', { method: 'PUT', body: JSON.stringify(cfg) });
export const testWazuh = (config?: Record<string, unknown>) =>
  request<{ ok: boolean; totalHits?: number; indexPattern?: string; error?: string }>('/api/wazuh/test', {
    method: 'POST',
    body: JSON.stringify({ config: config ?? {} }),
  });
export const getWazuhHits = (payload: {
  from: string;
  to: string;
  severities?: string[];
  minLevel?: number | null;
  maxLevel?: number | null;
  agentFilter?: string;
  ruleId?: string;
  selectionMode?: 'all' | 'tenants' | 'group';
  groupId?: string;
  tenantIds?: string[];
  config?: Record<string, unknown>;
}) => request<WazuhHitsResponse>('/api/wazuh/hits', { method: 'POST', body: JSON.stringify(payload), timeoutMs: 120_000 });

// ---------- Studio & Secrets ----------

export const getStudioOverview = () => request<StudioOverviewResponse>('/api/studio/overview');
export const upsertStudioGPU = (gpu: GpuHostSummary) =>
  request<{ ok: boolean; gpuHost: GpuHostSummary }>('/api/studio/gpus', { method: 'POST', body: JSON.stringify(gpu) });
export const deleteStudioGPU = (id: string) =>
  request<{ ok: boolean }>(`/api/studio/gpus/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const upsertStudioPreset = (preset: AiPresetItem) =>
  request<{ ok: boolean; preset: AiPresetItem }>('/api/studio/presets', {
    method: 'POST',
    body: JSON.stringify(preset),
  });
export const deleteStudioPreset = (id: string) =>
  request<{ ok: boolean }>(`/api/studio/presets/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const updateStudioWorkspace = (workspace: string, body: Record<string, unknown>) =>
  request<{ ok: boolean }>(`/api/studio/workspaces/${encodeURIComponent(workspace)}`, {
    method: 'PUT',
    body: JSON.stringify(body),
  });
export const syncWorkspaceSheetHeaders = (
  workspace: string,
  payload?: { spreadsheetId?: string; sheetName?: string; columns?: SheetColumnConfig[] },
) =>
  request<{ ok: boolean; ref: string; columns: number }>(
    `/api/studio/workspaces/${encodeURIComponent(workspace)}/sheet-sync-headers`,
    {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
    },
  );
export const updateStudioPipelineConfig = (key: string, value: unknown) =>
  request<{ ok: boolean }>(`/api/studio/pipeline-configs/${encodeURIComponent(key)}`, {
    method: 'PUT',
    body: JSON.stringify({ value }),
  });
export const testIrisConnection = (payload: {
  workspace: 'asoc' | 'soc' | 'poc';
  baseUrl?: string;
  verifyTls?: boolean;
}) =>
  request<IrisProbeResult>('/api/integrations/iris/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
export const testPlecopteraConnection = (payload: {
  apiUrl?: string;
  analystEmail?: string;
  apiKey?: string;
}) =>
  request<PlecopteraProbeResult>('/api/integrations/plecoptera/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
export const updateStudioPrompt = (key: string, content: string, changeNote: string) =>
  request<{ ok: boolean; prompt: StudioOverviewResponse['promptTemplates'][number] }>(
    `/api/studio/prompts/${encodeURIComponent(key)}`,
    { method: 'PUT', body: JSON.stringify({ content, changeNote }) },
  );
export const listPromptVersions = (key: string) =>
  request<{ key: string; items: PromptVersionItem[] }>(`/api/studio/prompts/${encodeURIComponent(key)}/versions`);
export const rollbackStudioPrompt = (key: string, versionNum: number, reason: string) =>
  request<{ ok: boolean; prompt: StudioOverviewResponse['promptTemplates'][number] }>(
    `/api/studio/prompts/${encodeURIComponent(key)}/rollback`,
    { method: 'POST', body: JSON.stringify({ versionNum, reason }) },
  );
export const resetStudioPrompt = (key: string) =>
  request<{ ok: boolean; prompt: StudioOverviewResponse['promptTemplates'][number] }>(
    `/api/studio/prompts/${encodeURIComponent(key)}/reset`,
    { method: 'POST', body: JSON.stringify({}) },
  );
export const previewPromptPdf = async (payload: {
  workspace?: 'asoc' | 'soc' | 'poc';
  markdown?: string;
  headerTemplate?: string;
  reportTemplateBody?: string;
  customCss?: string;
  alertSample?: string;
}): Promise<Blob> => {
  const { signal, cleanup } = createTimeoutSignal(60_000);
  let res: Response;
  try {
    res = await fetch('/api/studio/prompts/preview-pdf', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/pdf' },
      credentials: 'include',
      body: JSON.stringify(payload),
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'TimeoutError') {
      throw new APIError(408, 'Pratinjau PDF melebihi batas waktu (timeout)', { cause: err });
    }
    throw err;
  } finally {
    cleanup();
  }
  if (!res.ok) {
    const text = await res.text();
    let msg = `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(text) as { error?: string; message?: string };
      msg = parsed.error || parsed.message || msg;
    } catch {
      if (text) msg = text;
    }
    throw new APIError(res.status, msg);
  }
  return res.blob();
};

export const listStudioSecrets = () =>
  request<{ items: Array<{ key: string; description?: string; updatedBy?: string; updatedAt: string }> }>(
    '/api/studio/secrets',
  );
export const putStudioSecret = (key: string, value: string, description = '') =>
  request<{ ok: boolean }>(`/api/studio/secrets/${encodeURIComponent(key)}`, {
    method: 'PUT',
    body: JSON.stringify({ value, description }),
  });
export const deleteStudioSecret = (key: string) =>
  request<{ ok: boolean }>(`/api/studio/secrets/${encodeURIComponent(key)}`, { method: 'DELETE' });

export const exportStudioBundle = () => request<Record<string, unknown>>('/api/studio/export');
export const importStudioBundle = (bundle: unknown) =>
  request<{ ok: boolean; imported: Record<string, number> }>('/api/studio/import', {
    method: 'POST',
    body: JSON.stringify(bundle),
  });

// ---------- Google OAuth ----------

export const getGoogleOAuthStatus = () => request<GoogleOAuthStatus>('/api/integrations/google/status');
export const saveGoogleOAuthConfig = (cfg: { clientId: string; clientSecret: string; redirectUri: string }) =>
  request<{ ok: boolean; status: GoogleOAuthStatus }>('/api/integrations/google/config', {
    method: 'POST',
    body: JSON.stringify(cfg),
  });
export const getGoogleOAuthAuthURL = () => request<{ ok: boolean; url: string }>('/api/integrations/google/auth-url');
export const disconnectGoogleOAuth = () =>
  request<{ ok: boolean }>('/api/integrations/google/disconnect', { method: 'POST', body: JSON.stringify({}) });

// ---------- Troubleshooting & Users ----------

export const getAuditLogs = (params: { action?: string; resourceType?: string; actor?: string } = {}) => {
  const sp = new URLSearchParams();
  if (params.action) sp.set('action', params.action);
  if (params.resourceType) sp.set('resourceType', params.resourceType);
  if (params.actor) sp.set('actor', params.actor);
  sp.set('limit', '150');
  return request<{ items: AuditEntry[] }>(`/api/audit?${sp.toString()}`);
};
export const getHealthMatrix = () => request<HealthMatrixResponse>('/api/troubleshooting/health-matrix');
export const testHealthMatrix = () =>
  request<HealthMatrixResponse>('/api/troubleshooting/health-matrix/test', {
    method: 'POST',
    body: JSON.stringify({}),
    timeoutMs: 120_000,
  });
export const getConsoleRecent = (level = '', component = '') => {
  const sp = new URLSearchParams({ limit: '100' });
  if (level) sp.set('level', level);
  if (component) sp.set('component', component);
  return request<{ items: Array<{ id: number; timestamp: string; level: string; component: string; message: string; fields?: Record<string, unknown> }> }>(
    `/api/troubleshooting/console/recent?${sp.toString()}`,
  );
};
export const runRetentionPrune = (days = 0) =>
  request<{
    ok: boolean;
    result: {
      retentionDays: number;
      rawAlertRetentionDays?: number;
      stepPayloadsPruned: number;
      runRawAlertsPruned?: number;
      expiredRawLogsCleaned: number;
      expiredSessionsCleaned: number;
    };
  }>('/api/troubleshooting/prune', { method: 'POST', body: JSON.stringify({ days }), timeoutMs: 120_000 });

export const listUsers = () => request<{ items: AuthUser[] }>('/api/users');
export const createUser = (payload: { username: string; displayName: string; password: string; role: string }) =>
  request<{ ok: boolean; user: AuthUser }>('/api/users', { method: 'POST', body: JSON.stringify(payload) });
export const updateUser = (
  id: string,
  payload: { displayName?: string; role?: string; isActive?: boolean; password?: string },
) => request<{ ok: boolean; user: AuthUser }>(`/api/users/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
export const deleteUser = (id: string) => request<{ ok: boolean }>(`/api/users/${id}`, { method: 'DELETE' });

// ---------- Recommendation Library ----------

export interface RecommendationItem {
  id: string;
  title: string;
  category: string;
  content: string;
  tags: string[];
  alertTypes: string[];
  severityHint: string;
  usageCount: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  matchScore?: number;
  matchReasons?: string[];
}

export interface RecommendationPayload {
  title: string;
  category: string;
  content: string;
  tags: string[];
  alertTypes: string[];
  severityHint: string;
}

export const listRecommendations = (params: { q?: string; category?: string; severity?: string } = {}) => {
  const sp = new URLSearchParams();
  if (params.q) sp.set('q', params.q);
  if (params.category && params.category !== 'all') sp.set('category', params.category);
  if (params.severity && params.severity !== 'all') sp.set('severity', params.severity);
  const qs = sp.toString();
  return request<{ ok: boolean; items: RecommendationItem[]; categories: string[] }>(
    `/api/recommendations${qs ? `?${qs}` : ''}`,
  );
};

export const createRecommendation = (payload: RecommendationPayload) =>
  request<{ ok: boolean; item: RecommendationItem }>('/api/recommendations', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

export const updateRecommendation = (id: string, payload: RecommendationPayload) =>
  request<{ ok: boolean; item: RecommendationItem }>(`/api/recommendations/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });

export const deleteRecommendation = (id: string) =>
  request<{ ok: boolean }>(`/api/recommendations/${encodeURIComponent(id)}`, { method: 'DELETE' });

export const suggestRecommendations = (payload: {
  approvalId?: string;
  caseName?: string;
  ruleDescription?: string;
  ruleGroup?: string;
  severity?: string;
  markdown?: string;
}) =>
  request<{ ok: boolean; suggested: RecommendationItem[]; all: RecommendationItem[]; categories: string[] }>(
    '/api/recommendations/suggest',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );

export const markRecommendationsUsed = (ids: string[]) =>
  request<{ ok: boolean }>('/api/recommendations/use', {
    method: 'POST',
    body: JSON.stringify({ ids }),
  });

// ---------- SOC Feed (Pull-Based Deduplication / Export API v1) ----------

export interface SocFeedTenantMapping {
  sourceTenantId: string;
  mecopteraTenant: string;
  workspace: 'asoc' | 'soc' | 'poc' | string;
}

export interface SocFeedConfig {
  enabled: boolean;
  baseUrl: string;
  apiKey?: string;
  hasApiKey?: boolean;
  verifyTls: boolean;
  timeoutSeconds: number;
  syncIntervalSeconds: number;
  initialLookbackHours: number;
  defaultSampleLimit: number;
  defaultGpuProfile: string;
  tenantMappings: SocFeedTenantMapping[];
}

export interface SocFeedConfigOverride {
  enabled?: boolean;
  baseUrl?: string;
  apiKey?: string;
  clearApiKey?: boolean;
  verifyTls?: boolean;
  timeoutSeconds?: number;
  syncIntervalSeconds?: number;
  initialLookbackHours?: number;
  defaultSampleLimit?: number;
  defaultGpuProfile?: string;
  tenantMappings?: SocFeedTenantMapping[];
}

export interface SocFeedExportSummary {
  schema_version: string;
  dedup_closed: number;
  count?: number;
}

export interface SocFeedSyncStatus {
  enabled: boolean;
  configured: boolean;
  syncing: boolean;
  stopped?: boolean;
  hasMore?: boolean;
  cursorSince?: string;
  lastSyncAt?: string;
  lastSuccessAt?: string;
  lastError?: string;
  lastDedupSynced: number;
  summary?: SocFeedExportSummary;
}

export interface SocFeedTopPreview {
  aggregationId: string;
  title: string;
  actor: string;
  target: string;
  tenantId: string;
}

export interface SocFeedBentoBlock {
  blockKey: string;
  title: string;
  basePriority: string;
  clusterCount: number;
  rawCount: number;
  noisePct: number;
  maxPriority: string;
  categoryCounts: Record<string, number>;
  topPreview?: SocFeedTopPreview;
}

export interface SocFeedExcludeRule {
  id: string;
  workspace: string;
  tenantId: string;
  name: string;
  dql: string;
  enabled: boolean;
  createdBy?: string;
  updatedAt?: string;
}

export interface SocFeedOverviewResponse {
  ok: boolean;
  workspace: string;
  totalRawAlerts: number;
  totalClusters: number;
  noiseReductionPct: number;
  excludedCount?: number;
  dataSource?: 'cache_24h' | 'live_api' | string;
  liveTruncated?: boolean;
  priorityCounts: Record<string, number>;
  tenants: string[];
  blocks: SocFeedBentoBlock[];
  sync: SocFeedSyncStatus;
}

export interface SocFeedPromotionInfo {
  runId: string;
  ticketNumber?: string;
  irisCaseId?: string;
  promotedBy?: string;
  promotedAt: string;
}

export interface SocFeedClusterItem {
  aggregationId: string;
  tenantId: string;
  mecopteraTenant?: string;
  status: string;
  blockKey: string;
  domain: string;
  primaryCategory: string;
  category: string;
  subcategory: string;
  actionTtp: string;
  priority: string;
  ruleId: string;
  ruleLevel?: number;
  ruleDescription: string;
  actor: string;
  target: string;
  eventCount: number;
  ocsfSeverityId: number;
  confidenceScore: number;
  isSuppressed: boolean;
  windowStart?: string;
  windowEnd?: string;
  alreadyPromoted: boolean;
  promotion?: SocFeedPromotionInfo;
  excluded?: boolean;
  excludedBy?: string[];
}

export interface SocFeedClusterListResponse {
  ok: boolean;
  workspace: string;
  total: number;
  excludedCount?: number;
  dataSource?: 'cache_24h' | 'live_api' | string;
  liveTruncated?: boolean;
  limit: number;
  offset: number;
  items: SocFeedClusterItem[];
}

export interface SocFeedRawItem {
  event_id: string;
  timestamp: string;
  ingested_at: string;
  tenant_id: string;
  normalized?: Record<string, unknown>;
  raw_payload?: unknown;
}

export interface SocFeedRawResponse {
  ok: boolean;
  aggregationId: string;
  total: number;
  count: number;
  hasMore: boolean;
  includeRaw?: boolean;
  rawItems: SocFeedRawItem[];
  opensearchPayload: Record<string, unknown>;
}

export interface SocFeedPromoteRequest {
  workspace: string;
  gpuProfile?: string;
  isDryRun?: boolean;
  forcePromote?: boolean;
  sampleLimit?: number;
  clusterIds: string[];
}

export interface SocFeedPromoteItemOutcome {
  clusterId: string;
  status: 'queued' | 'already_promoted' | 'duplicate_warning' | 'skipped' | 'error' | string;
  runId?: string;
  ticketNumber?: string;
  irisCaseId?: string;
  isDryRun: boolean;
  reason?: string;
  error?: string;
}

export interface SocFeedPromoteResponse {
  ok: boolean;
  enqueuedCount: number;
  alreadyPromotedCount: number;
  duplicateCount: number;
  failedCount: number;
  items: SocFeedPromoteItemOutcome[];
}

export const getSocFeedConfig = () =>
  request<{ ok: boolean; config: SocFeedConfig; sync: SocFeedSyncStatus }>('/api/soc-feed/config');

export const saveSocFeedConfig = (payload: SocFeedConfig & { clearApiKey?: boolean }) =>
  request<{ ok: boolean; config: SocFeedConfig; sync: SocFeedSyncStatus }>('/api/soc-feed/config', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });

export const testSocFeed = (config?: SocFeedConfigOverride) =>
  request<{ ok: boolean; summary?: SocFeedExportSummary; error?: string }>('/api/soc-feed/test', {
    method: 'POST',
    body: JSON.stringify(config ? { config } : {}),
    timeoutMs: 45_000,
  });

export const syncSocFeed = (opts?: { resetCursor?: boolean }) =>
  request<{ ok: boolean; sync: SocFeedSyncStatus; error?: string }>('/api/soc-feed/sync', {
    method: 'POST',
    body: JSON.stringify(opts ?? {}),
    timeoutMs: 60_000,
  });

export const stopSocFeedSync = () =>
  request<{ ok: boolean; sync: SocFeedSyncStatus; error?: string }>('/api/soc-feed/sync/stop', {
    method: 'POST',
    body: JSON.stringify({}),
  });

export const getSocFeedOverview = (
  params: {
    workspace?: string;
    tenant?: string;
    priority?: string;
    status?: string;
    range?: string;
    from?: string;
    to?: string;
    search?: string;
    minLevel?: string | number;
    maxLevel?: string | number;
    ruleId?: string;
    ruleDesc?: string;
    actor?: string;
    target?: string;
    activity?: string;
    minEvents?: string | number;
    includeExcluded?: boolean;
    lite?: boolean;
  } = {},
) => {
  const sp = new URLSearchParams();
  if (params.workspace) sp.set('workspace', params.workspace);
  if (params.tenant && params.tenant !== 'all') sp.set('tenant', params.tenant);
  if (params.priority && params.priority !== 'all') sp.set('priority', params.priority);
  if (params.status) sp.set('status', params.status);
  if (params.range) sp.set('range', params.range);
  if (params.from) sp.set('from', params.from);
  if (params.to) sp.set('to', params.to);
  if (params.search) sp.set('search', params.search);
  if (params.minLevel !== undefined && String(params.minLevel).trim() !== '') sp.set('minLevel', String(params.minLevel));
  if (params.maxLevel !== undefined && String(params.maxLevel).trim() !== '') sp.set('maxLevel', String(params.maxLevel));
  if (params.ruleId) sp.set('ruleId', params.ruleId);
  if (params.ruleDesc) sp.set('ruleDesc', params.ruleDesc);
  if (params.actor) sp.set('actor', params.actor);
  if (params.target) sp.set('target', params.target);
  if (params.activity) sp.set('activity', params.activity);
  if (params.minEvents !== undefined && String(params.minEvents).trim() !== '') sp.set('minEvents', String(params.minEvents));
  if (params.includeExcluded) sp.set('includeExcluded', '1');
  if (params.lite) sp.set('lite', '1');
  const qs = sp.toString();
  return request<SocFeedOverviewResponse>(`/api/soc-feed/overview${qs ? `?${qs}` : ''}`);
};

export const getSocFeedClusters = (
  params: {
    workspace?: string;
    block?: string;
    category?: string;
    tenant?: string;
    priority?: string;
    status?: string;
    range?: string;
    from?: string;
    to?: string;
    search?: string;
    minLevel?: string | number;
    maxLevel?: string | number;
    ruleId?: string;
    ruleDesc?: string;
    actor?: string;
    target?: string;
    activity?: string;
    minEvents?: string | number;
    includeExcluded?: boolean;
    sortBy?: string;
    sortDir?: string;
    limit?: number;
    offset?: number;
  } = {},
) => {
  const sp = new URLSearchParams();
  if (params.workspace) sp.set('workspace', params.workspace);
  if (params.block && params.block !== 'all') sp.set('block', params.block);
  if (params.category && params.category !== 'all') sp.set('category', params.category);
  if (params.tenant && params.tenant !== 'all') sp.set('tenant', params.tenant);
  if (params.priority && params.priority !== 'all') sp.set('priority', params.priority);
  if (params.status) sp.set('status', params.status);
  if (params.range) sp.set('range', params.range);
  if (params.from) sp.set('from', params.from);
  if (params.to) sp.set('to', params.to);
  if (params.search) sp.set('search', params.search);
  if (params.minLevel !== undefined && String(params.minLevel).trim() !== '') sp.set('minLevel', String(params.minLevel));
  if (params.maxLevel !== undefined && String(params.maxLevel).trim() !== '') sp.set('maxLevel', String(params.maxLevel));
  if (params.ruleId) sp.set('ruleId', params.ruleId);
  if (params.ruleDesc) sp.set('ruleDesc', params.ruleDesc);
  if (params.actor) sp.set('actor', params.actor);
  if (params.target) sp.set('target', params.target);
  if (params.activity) sp.set('activity', params.activity);
  if (params.minEvents !== undefined && String(params.minEvents).trim() !== '') sp.set('minEvents', String(params.minEvents));
  if (params.includeExcluded) sp.set('includeExcluded', '1');
  if (params.sortBy) sp.set('sortBy', params.sortBy);
  if (params.sortDir) sp.set('sortDir', params.sortDir);
  sp.set('limit', String(params.limit ?? 50));
  sp.set('offset', String(params.offset ?? 0));
  return request<SocFeedClusterListResponse>(`/api/soc-feed/clusters?${sp.toString()}`);
};

export const getSocFeedExcludes = (workspace: string) =>
  request<{ ok: boolean; rules: SocFeedExcludeRule[] }>(
    `/api/soc-feed/excludes?workspace=${encodeURIComponent(workspace)}`,
  );

export const saveSocFeedExcludes = (workspace: string, rules: SocFeedExcludeRule[]) =>
  request<{ ok: boolean; rules: SocFeedExcludeRule[] }>('/api/soc-feed/excludes', {
    method: 'PUT',
    body: JSON.stringify({ workspace, rules }),
  });

export const getSocFeedClusterRaw = (id: string, limit = 50, offset = 0) =>
  request<SocFeedRawResponse>(
    `/api/soc-feed/clusters/${encodeURIComponent(id)}/raw?limit=${limit}&offset=${offset}`,
    { timeoutMs: 45_000 },
  );

export const promoteSocFeedClusters = (payload: SocFeedPromoteRequest) =>
  request<SocFeedPromoteResponse>('/api/soc-feed/promote', {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 120_000,
  });
