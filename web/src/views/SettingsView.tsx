import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useI18n } from '../lib/i18n';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Building2,
  Cloud,
  Cpu,
  ExternalLink,
  FolderOpen,
  KeyRound,
  Layers,
  Palette,
  Pencil,
  Plus,
  PlugZap,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  Sliders,
  Table2,
  Trash2,
  Unlink,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import {
  avatarUrlForUser,
  createUser,
  deleteStudioGPU,
  deleteStudioSecret,
  deleteUser,
  disconnectGoogleOAuth,
  getCounters,
  getGoogleOAuthAuthURL,
  getGoogleOAuthStatus,
  getStudioOverview,
  getWazuhConfig,
  listStudioSecrets,
  listUsers,
  putStudioSecret,
  runRetentionPrune,
  saveGoogleOAuthConfig,
  saveWazuhConfig,
  syncCounters,
  syncWorkspaceSheetHeaders,
  testIrisConnection,
  testPlecopteraConnection,
  testWazuh,
  updateStudioPipelineConfig,
  updateStudioWorkspace,
  updateUser,
  upsertStudioGPU,
  type CounterSnapshot,
  type DriveReportFormat,
  type IrisProbeResult,
  type PlecopteraProbeResult,
  type SheetColumnConfig,
  type SheetSortOrder,
  type WazuhConfig,
} from '../lib/api';
import { WorkspaceAppearancePanel } from '../components/settings/WorkspaceAppearancePanel';
import { SocFeedSettingsSection } from '../components/settings/SocFeedSettingsSection';
import { AIPresetManager } from '../components/studio/AIPresetManager';
import { SectionCard, StatusPill, UserAvatar } from '../components/ui/Primitives';
import type { WorkspaceThemeKey } from '../lib/workspaceTheme';

type SettingsTab = 'appearance' | 'runtime' | 'tenants' | 'wazuh' | 'socfeed' | 'vault' | 'gpu' | 'users';
type RuntimeSubTab = 'services' | 'retention' | 'drive' | 'sheets';

const VALID_SETTINGS_TABS: SettingsTab[] = ['appearance', 'runtime', 'tenants', 'wazuh', 'socfeed', 'vault', 'gpu', 'users'];

const RUNTIME_SUB_TABS: Array<{ key: RuntimeSubTab; label: string }> = [
  { key: 'services', label: 'Runtime & Layanan' },
  { key: 'retention', label: 'Auto-Retention' },
  { key: 'drive', label: 'Google Drive' },
  { key: 'sheets', label: 'Google Sheets' },
];

function wsSwitchBtnClass(ws: 'asoc' | 'soc' | 'poc', active: boolean): string {
  if (!active) {
    return 'border border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60';
  }
  if (ws === 'soc') {
    return 'border bg-[var(--indigo-bg)] text-[var(--indigo)] border-[var(--indigo-line)] shadow-xs';
  }
  if (ws === 'poc') {
    return 'border bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)] shadow-xs';
  }
  return 'border bg-[var(--sky-pill-bg)] text-[var(--sky-pill-ink)] border-[var(--sky-pill-line)] shadow-xs';
}

const DEFAULT_MTTD_COLUMNS: SheetColumnConfig[] = [
  { id: 'col_date', header: 'Tanggal', source: 'date_wib' },
  { id: 'col_wazuh_id', header: 'Wazuh Log ID', source: 'wazuh_id' },
  { id: 'col_tenant', header: 'Tenant', source: 'tenant' },
  { id: 'col_wazuh_ts', header: 'Timestamp Wazuh', source: 'wazuh_timestamp' },
  { id: 'col_detected_ts', header: 'Timestamp Detected', source: 'detected_time' },
  { id: 'col_iris_id', header: 'IRIS Case ID', source: 'iris_case_id' },
  { id: 'col_iris_closed', header: 'IRIS Closed', source: 'iris_closed_time' },
];

const SHEET_FIELD_SOURCES: Array<{ value: string; label: string; sample: string }> = [
  { value: 'date_wib', label: 'Tanggal WIB', sample: '15/12/2026' },
  { value: 'wazuh_id', label: 'Wazuh Log ID', sample: '1765789123.90412' },
  { value: 'tenant', label: 'Tenant', sample: 'tenant-a' },
  { value: 'wazuh_timestamp', label: 'Timestamp Wazuh (WIB)', sample: '15/12/2026 10:12:04' },
  { value: 'detected_time', label: 'Timestamp Detected (WIB)', sample: '15/12/2026 10:14:30' },
  { value: 'iris_case_id', label: 'IRIS Case ID', sample: '3012' },
  { value: 'iris_closed_time', label: 'IRIS Closed (WIB)', sample: '15/12/2026 10:29:10' },
  { value: 'mttd', label: 'MTTD (hh:mm:ss)', sample: '00:02:26' },
  { value: 'mttr', label: 'MTTR (hh:mm:ss)', sample: '00:14:40' },
  { value: 'ticket_number', label: 'Nomor Tiket', sample: 'ASOC-2026-50210' },
  { value: 'case_name', label: 'Judul Case / Insiden', sample: '[HIGH] SQL Injection pada Web Portal' },
  { value: 'severity', label: 'Severity', sample: 'high' },
  { value: 'classification', label: 'Klasifikasi (TP/FP)', sample: 'True Positive' },
  { value: 'primary_ip', label: 'Primary Attacker IP', sample: '185.220.101.44' },
  { value: 'source_ips', label: 'Semua Source IP', sample: '185.220.101.44, 45.155.205.9' },
  { value: 'affected_agents', label: 'Target Agent', sample: 'web-prod-01' },
  { value: 'rule_ids', label: 'Wazuh Rule IDs', sample: '31104, 31106' },
  { value: 'created_by', label: 'Analis Pembuat', sample: 'analyst01' },
  { value: 'decided_by', label: 'Reviewer Approval', sample: 'lead_soc' },
  { value: 'gdoc_url', label: 'Link Laporan Drive', sample: 'https://docs.google.com/document/d/...' },
  { value: 'raw_alert_url', label: 'Link Alert JSON Drive', sample: 'https://drive.google.com/file/d/...' },
  { value: 'workspace', label: 'Workspace (ASOC/SOC)', sample: 'ASOC' },
  { value: 'custom', label: 'Custom Template ({{var}})', sample: '' },
];

const DRIVE_FILENAME_VARS = [
  '{{ticket}}',
  '{{case_name}}',
  '{{tenant}}',
  '{{iris_case_id}}',
  '{{workspace}}',
  '{{severity}}',
  '{{date_wib}}',
];

function extractGoogleId(raw: string): string {
  const s = (raw || '').trim();
  if (!s) return '';
  const patterns = [
    /\/folders\/([a-zA-Z0-9_-]+)/,
    /\/spreadsheets\/d\/([a-zA-Z0-9_-]+)/,
    /\/document\/d\/([a-zA-Z0-9_-]+)/,
    /\/file\/d\/([a-zA-Z0-9_-]+)/,
    /[?&]id=([a-zA-Z0-9_-]+)/,
  ];
  for (const re of patterns) {
    const m = s.match(re);
    if (m?.[1]) return m[1];
  }
  return s;
}

function colIndexToLetter(n: number): string {
  if (n <= 0) return 'A';
  let cur = n;
  let out = '';
  while (cur > 0) {
    cur--;
    out = String.fromCharCode(65 + (cur % 26)) + out;
    cur = Math.floor(cur / 26);
  }
  return out;
}

function normalizeSheetColumns(rawCols?: Array<SheetColumnConfig | string>): SheetColumnConfig[] {
  if (!Array.isArray(rawCols) || rawCols.length === 0) {
    return DEFAULT_MTTD_COLUMNS.map((c) => ({ ...c }));
  }
  const objectCols = rawCols.filter(
    (c): c is SheetColumnConfig => typeof c === 'object' && c !== null && ('source' in c || 'header' in c),
  );
  if (objectCols.length === 0) {
    return DEFAULT_MTTD_COLUMNS.map((c) => ({ ...c }));
  }
  return objectCols.map((c, idx) => ({
    id: (c.id || `col_${idx + 1}`).trim(),
    header: (c.header || '').trim(),
    source: (c.source || 'custom').trim(),
    template: c.template || '',
  }));
}

function renderSampleColumnCell(col: SheetColumnConfig): string {
  if (col.source === 'custom') {
    let val = col.template || '';
    for (const src of SHEET_FIELD_SOURCES) {
      if (src.value !== 'custom') {
        val = val.split(`{{${src.value}}}`).join(src.sample);
      }
    }
    return val.trim() || '-';
  }
  return SHEET_FIELD_SOURCES.find((s) => s.value === col.source)?.sample || '-';
}

export function SettingsView({
  currentUserId,
  sandboxMode,
  activeWorkspace,
  isDark,
  reducedEffects,
  onToggleReducedEffects,
  onSwitchWorkspace,
  activeTab,
  onChangeTab,
  onToast,
}: {
  currentUserId: string;
  sandboxMode: boolean;
  activeWorkspace: WorkspaceThemeKey;
  isDark: boolean;
  reducedEffects: boolean;
  onToggleReducedEffects: () => void;
  onSwitchWorkspace: (ws: WorkspaceThemeKey) => void;
  activeTab?: string;
  onChangeTab?: (tab: string) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const { tx } = useI18n();
  const qc = useQueryClient();
  const initialTab: SettingsTab =
    activeTab && VALID_SETTINGS_TABS.includes(activeTab as SettingsTab) ? (activeTab as SettingsTab) : 'runtime';
  const [tab, setTabState] = useState<SettingsTab>(initialTab);

  useEffect(() => {
    if (activeTab && VALID_SETTINGS_TABS.includes(activeTab as SettingsTab)) {
      setTabState(activeTab as SettingsTab);
    }
  }, [activeTab]);

  const setTab = (next: SettingsTab) => {
    setTabState(next);
    onChangeTab?.(next);
  };

  const studioQ = useQuery({ queryKey: ['studio-overview'], queryFn: getStudioOverview });
  const oauthQ = useQuery({ queryKey: ['google-oauth-status'], queryFn: getGoogleOAuthStatus });
  const secretsQ = useQuery({ queryKey: ['studio-secrets'], queryFn: listStudioSecrets });
  const wazuhQ = useQuery({ queryKey: ['wazuh-config'], queryFn: getWazuhConfig });
  const usersQ = useQuery({ queryKey: ['users'], queryFn: listUsers });
  const [tenantWs, setTenantWs] = useState<'asoc' | 'soc' | 'poc'>('asoc');
  const wsCountersQ = useQuery({
    queryKey: ['counters', tenantWs],
    queryFn: () => getCounters(tenantWs) as Promise<CounterSnapshot>,
  });

  // 1. Runtime & Workspace Profile
  const [rtForm, setRtForm] = useState({
    approvalDeadlineWib: '18:00',
    autoRetentionEnabled: true,
    stepPayloadRetentionDays: 30,
    rawAlertRetentionDays: 30,
    retentionSweepHours: 6,
    ipIntelUrl: '',
    neuropteraBaseUrl: '',
    plecopteraApiUrl: '',
    plecopteraAnalystEmail: '',
    plecopteraLookupMode: 'auto',
    plecopteraIpSources: 'abuseipdb,ipapi_is,shodan_internetdb,virustotal',
    plecopteraHashSources: 'circl_hashlookup,malwarebazaar,threatfox,virustotal',
    plecopteraCveSources: 'nvd_cve,cisa_kev,first_epss,mitre_cwe',
    gotenbergUrl: '',
    irisBaseUrl: '',
    irisVerifyTls: true,
    socIrisBaseUrl: '',
    socIrisVerifyTls: true,
    pocIrisBaseUrl: '',
    pocIrisVerifyTls: true,
  });
  const [storageWs, setStorageWs] = useState<'asoc' | 'soc' | 'poc'>('asoc');
  const [runtimeSubTab, setRuntimeSubTab] = useState<RuntimeSubTab>('services');
  const [irisWs, setIrisWs] = useState<'asoc' | 'soc' | 'poc'>('asoc');
  const runtimeTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [sheetId, setSheetId] = useState('');
  const [sheetName, setSheetName] = useState('MTTD');
  const [sheetCols, setSheetCols] = useState<SheetColumnConfig[]>(() =>
    DEFAULT_MTTD_COLUMNS.map((c) => ({ ...c })),
  );
  const [sheetSortColIdx, setSheetSortColIdx] = useState<number>(5);
  const [sheetSortOrder, setSheetSortOrder] = useState<SheetSortOrder>('ASCENDING');

  const [driveReportFolderId, setDriveReportFolderId] = useState('');
  const [driveRawFolderId, setDriveRawFolderId] = useState('');
  const [driveReportFormat, setDriveReportFormat] = useState<DriveReportFormat>('gdoc');
  const [driveReportFileName, setDriveReportFileName] = useState('{{ticket}} - {{case_name}}');
  const [driveRawFileName, setDriveRawFileName] = useState('{{ticket}} - {{case_name}}.json');

  // 2. Tenant & Counter
  const [editingTenantKey, setEditingTenantKey] = useState<string | null>(null);
  const [newTenKey, setNewTenKey] = useState('');
  const [newTenLabel, setNewTenLabel] = useState('');
  const [newTenIris, setNewTenIris] = useState(8);
  const [newTenGdoc, setNewTenGdoc] = useState('');
  const [newTenRaw, setNewTenRaw] = useState('');
  const [newTenEmails, setNewTenEmails] = useState('');
  const [counterCaseID, setCounterCaseID] = useState('');
  const [counterTickets, setCounterTickets] = useState<Record<string, string>>({});

  // 3. Wazuh & Indexer
  const [wzForm, setWzForm] = useState<WazuhConfig>({
    indexerUrl: '',
    username: '',
    password: '',
    indexPattern: 'wazuh-alerts-*',
    verifyTls: false,
    tenantIndexers: [],
    tenantGroups: [],
  });
  const [clearWzPassword, setClearWzPassword] = useState(false);
  const [wzTestResult, setWzTestResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [newWzId, setNewWzId] = useState('');
  const [newWzName, setNewWzName] = useState('');
  const [newWzPattern, setNewWzPattern] = useState('wazuh-alerts-*4.x-');

  // 4. Google OAuth2 + Vault
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [redirectUri, setRedirectUri] = useState(`${window.location.origin}/api/integrations/google/callback`);
  const [secKey, setSecKey] = useState('iris_api_key');
  const [secVal, setSecVal] = useState('');
  const [secDesc, setSecDesc] = useState('');

  // 5. GPU Nodes & Per-GPU Default AI Models
  const [gpuId, setGpuId] = useState('');
  const [gpuName, setGpuName] = useState('');
  const [gpuUrl, setGpuUrl] = useState('http://localhost:11434');
  const [gpuSlots, setGpuSlots] = useState(1);
  const [gpuFallback, setGpuFallback] = useState('');
  const [gpuAutoFailover, setGpuAutoFailover] = useState(false);

  // 6. Users
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'analyst' | 'admin'>('analyst');

  useEffect(() => {
    const rt = studioQ.data?.pipelineConfigs?.runtime;
    if (rt) {
      const stepDays = rt.stepPayloadRetentionDays ?? 30;
      setRtForm({
        approvalDeadlineWib: rt.approvalDeadlineWib || '18:00',
        autoRetentionEnabled: rt.autoRetentionEnabled !== false,
        stepPayloadRetentionDays: stepDays,
        rawAlertRetentionDays: rt.rawAlertRetentionDays ?? stepDays,
        retentionSweepHours: rt.retentionSweepHours ?? 6,
        ipIntelUrl: rt.ipIntelUrl || '',
        neuropteraBaseUrl: rt.neuropteraBaseUrl || rt.neuropetraBaseUrl || '',
        plecopteraApiUrl: rt.plecopteraApiUrl || '',
        plecopteraAnalystEmail: rt.plecopteraAnalystEmail || '',
        plecopteraLookupMode: rt.plecopteraLookupMode || 'auto',
        plecopteraIpSources: rt.plecopteraIpSources || 'abuseipdb,ipapi_is,shodan_internetdb,virustotal',
        plecopteraHashSources: rt.plecopteraHashSources || 'circl_hashlookup,malwarebazaar,threatfox,virustotal',
        plecopteraCveSources: rt.plecopteraCveSources || 'nvd_cve,cisa_kev,first_epss,mitre_cwe',
        gotenbergUrl: rt.gotenbergUrl || '',
        irisBaseUrl: rt.irisBaseUrl || '',
        irisVerifyTls: typeof rt.irisVerifyTls === 'boolean' ? rt.irisVerifyTls : true,
        socIrisBaseUrl: rt.socIrisBaseUrl || '',
        socIrisVerifyTls: typeof rt.socIrisVerifyTls === 'boolean' ? rt.socIrisVerifyTls : true,
        pocIrisBaseUrl: rt.pocIrisBaseUrl || '',
        pocIrisVerifyTls: typeof rt.pocIrisVerifyTls === 'boolean' ? rt.pocIrisVerifyTls : true,
      });
    }
    const targetWs = studioQ.data?.workspaceProfiles.find((w) => w.workspace === storageWs);
    if (targetWs) {
      const sc = targetWs.sheetConfig ?? {};
      const normCols = normalizeSheetColumns(sc.columns);
      setSheetId(sc.spreadsheetId || '');
      setSheetName(sc.sheetName || 'MTTD');
      setSheetCols(normCols);
      if (typeof sc.sortColumnIndex === 'number') {
        setSheetSortColIdx(sc.sortColumnIndex);
      } else {
        const irisIdx = normCols.findIndex((c) => c.source === 'iris_case_id');
        setSheetSortColIdx(irisIdx >= 0 ? irisIdx : -1);
      }
      setSheetSortOrder(sc.sortOrder || 'ASCENDING');

      const dc = sc.driveConfig ?? {};
      setDriveReportFolderId(dc.defaultReportFolderId || '');
      setDriveRawFolderId(dc.defaultRawFolderId || '');
      setDriveReportFormat((dc.reportFormat as DriveReportFormat) || 'gdoc');
      setDriveReportFileName(dc.reportFileNameTemplate || '{{ticket}} - {{case_name}}');
      setDriveRawFileName(dc.rawFileNameTemplate || '{{ticket}} - {{case_name}}.json');
    }
  }, [studioQ.data, storageWs]);

  useEffect(() => {
    if (wsCountersQ.data) {
      setCounterCaseID(wsCountersQ.data.lastIrisCaseId || '');
      setCounterTickets(wsCountersQ.data.ticketsByTenant || {});
    }
  }, [wsCountersQ.data, tenantWs]);

  useEffect(() => {
    if (wazuhQ.data?.config) {
      setWzForm({
        ...wazuhQ.data.config,
        password: '',
      });
      setClearWzPassword(false);
    }
  }, [wazuhQ.data]);

  const [irisTestResults, setIrisTestResults] = useState<Partial<Record<'asoc' | 'soc' | 'poc', IrisProbeResult>>>({});
  const [testingIrisWs, setTestingIrisWs] = useState<'asoc' | 'soc' | 'poc' | null>(null);
  const [plecTestResult, setPlecTestResult] = useState<PlecopteraProbeResult | null>(null);
  const [testingPlec, setTestingPlec] = useState(false);

  const handleTestPlecoptera = async () => {
    setTestingPlec(true);
    try {
      const res = await testPlecopteraConnection({
        apiUrl: rtForm.plecopteraApiUrl.trim(),
        analystEmail: rtForm.plecopteraAnalystEmail.trim(),
      });
      setPlecTestResult(res);
      if (res.ok) {
        void qc.invalidateQueries({ queryKey: ['v3-meta'] });
        void qc.invalidateQueries({ queryKey: ['health-matrix'] });
        onToast(
          'success',
          `Enrichment Platform terhubung (${res.analystEmail || 'OK'} · role: ${res.analystRole || '-'} · ${res.latencyMs} ms)`,
        );
      } else {
        onToast('error', res.error || 'Gagal terhubung ke Enrichment Platform');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gagal menguji koneksi Enrichment Platform';
      onToast('error', msg);
    } finally {
      setTestingPlec(false);
    }
  };

  const handleTestIris = async (ws: 'asoc' | 'soc' | 'poc') => {
    setTestingIrisWs(ws);
    try {
      const baseUrl =
        ws === 'soc'
          ? rtForm.socIrisBaseUrl.trim()
          : ws === 'poc'
            ? rtForm.pocIrisBaseUrl.trim()
            : rtForm.irisBaseUrl.trim();
      const verifyTls =
        ws === 'soc'
          ? rtForm.socIrisVerifyTls
          : ws === 'poc'
            ? rtForm.pocIrisVerifyTls
            : rtForm.irisVerifyTls;
      const res = await testIrisConnection({ workspace: ws, baseUrl, verifyTls });
      setIrisTestResults((prev) => ({ ...prev, [ws]: res }));
      if (res.ok) {
        void qc.invalidateQueries({ queryKey: ['v3-meta'] });
        void qc.invalidateQueries({ queryKey: ['health-matrix'] });
        onToast(
          'success',
          `IRIS ${ws.toUpperCase()} terhubung (${res.apiVersion.toUpperCase()} · ${res.irisVersion || 'OK'} · ${res.latencyMs} ms)`,
        );
      } else {
        onToast('error', res.error || `Gagal terhubung ke IRIS ${ws.toUpperCase()}`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gagal menguji koneksi IRIS';
      onToast('error', msg);
    } finally {
      setTestingIrisWs(null);
    }
  };

  const runtimeMut = useMutation({
    mutationFn: (patch: Record<string, unknown>) =>
      updateStudioPipelineConfig('runtime', {
        ...(studioQ.data?.pipelineConfigs.runtime ?? {}),
        ...patch,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      void qc.invalidateQueries({ queryKey: ['healthz'] });
      void qc.invalidateQueries({ queryKey: ['v3-meta'] });
      onToast('success', 'Konfigurasi runtime diperbarui');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const pruneNowMut = useMutation({
    mutationFn: () => runRetentionPrune(0),
    onSuccess: (r) => {
      onToast(
        'success',
        `Prune selesai: ${r.result.stepPayloadsPruned} step payload, ${r.result.runRawAlertsPruned ?? 0} raw alert run, ${r.result.expiredRawLogsCleaned} raw log & ${r.result.expiredSessionsCleaned} sesi dibersihkan`,
      );
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const buildMergedSheetConfig = () => {
    const cleanCols = sheetCols.map((c, idx) => ({
      id: (c.id || `col_${idx + 1}`).trim(),
      header: (c.header || '').trim() || `Kolom ${idx + 1}`,
      source: (c.source || 'custom').trim(),
      ...(c.source === 'custom' ? { template: c.template || '' } : {}),
    }));
    const clampedSort =
      sheetSortColIdx >= 0 && sheetSortColIdx < cleanCols.length ? sheetSortColIdx : -1;
    return {
      spreadsheetId: extractGoogleId(sheetId),
      sheetName: sheetName.trim() || 'MTTD',
      columns: cleanCols,
      sortColumnIndex: clampedSort,
      sortOrder: sheetSortOrder,
      driveConfig: {
        defaultReportFolderId: extractGoogleId(driveReportFolderId),
        defaultRawFolderId: extractGoogleId(driveRawFolderId),
        reportFormat: driveReportFormat,
        reportFileNameTemplate: driveReportFileName.trim() || '{{ticket}} - {{case_name}}',
        rawFileNameTemplate: driveRawFileName.trim() || '{{ticket}} - {{case_name}}.json',
      },
    };
  };

  const saveDriveMut = useMutation({
    mutationFn: async () => {
      const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === storageWs);
      if (!wp) throw new Error(`Profil workspace ${storageWs.toUpperCase()} tidak ditemukan`);
      await updateStudioWorkspace(storageWs, {
        ...wp,
        sheetConfig: buildMergedSheetConfig(),
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      onToast('success', `Pengaturan penyimpanan Google Drive (${storageWs.toUpperCase()}) tersimpan`);
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const saveSheetMut = useMutation({
    mutationFn: async () => {
      const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === storageWs);
      if (!wp) throw new Error(`Profil workspace ${storageWs.toUpperCase()} tidak ditemukan`);
      await updateStudioWorkspace(storageWs, {
        ...wp,
        sheetConfig: buildMergedSheetConfig(),
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      onToast('success', `Konfigurasi Google Sheets (${storageWs.toUpperCase()}) tersimpan`);
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const syncHeadersMut = useMutation({
    mutationFn: async () => {
      const merged = buildMergedSheetConfig();
      if (!merged.spreadsheetId) {
        throw new Error('Spreadsheet ID / URL Google Sheets wajib diisi terlebih dahulu');
      }
      return syncWorkspaceSheetHeaders(storageWs, {
        spreadsheetId: merged.spreadsheetId,
        sheetName: merged.sheetName,
        columns: merged.columns,
      });
    },
    onSuccess: (res) => {
      onToast('success', `${res.columns} header kolom disinkronkan ke baris 1 Google Sheets (${storageWs.toUpperCase()})`);
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const addTenantMut = useMutation({
    mutationFn: async () => {
      const key = (editingTenantKey || newTenKey).trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
      if (!key || !newTenLabel.trim()) throw new Error('Key dan Label tenant wajib diisi');
      const emails = newTenEmails
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === tenantWs);
      if (!wp) throw new Error(`Profil workspace ${tenantWs.toUpperCase()} tidak ditemukan`);
      const cleanGdoc = extractGoogleId(newTenGdoc);
      const cleanRaw = extractGoogleId(newTenRaw);
      const exists = (wp.tenants ?? []).some((t) => t.key === key);
      const nextTenants = exists
        ? (wp.tenants ?? []).map((t) =>
            t.key === key
              ? {
                  ...t,
                  label: newTenLabel.trim(),
                  irisCustomerId: Number(newTenIris) || 1,
                  gdocFolderId: tenantWs !== 'soc' ? cleanGdoc : t.gdocFolderId,
                  rawFolderId: tenantWs !== 'soc' ? cleanRaw : t.rawFolderId,
                  emails,
                }
              : t,
          )
        : [
            ...(wp.tenants ?? []),
            {
              key,
              label: newTenLabel.trim(),
              irisCustomerId: Number(newTenIris) || 1,
              gdocFolderId: tenantWs !== 'soc' ? cleanGdoc : '',
              rawFolderId: tenantWs !== 'soc' ? cleanRaw : '',
              emails,
            },
          ];
      await updateStudioWorkspace(tenantWs, { ...wp, tenants: nextTenants });
      const curKeys = nextTenants.map((t) => t.key);
      await syncCounters({
        workspace: tenantWs,
        tenants: curKeys,
        ticketsByTenant: exists ? undefined : { [key]: `${key.toUpperCase()}-0000` },
      });
      return exists;
    },
    onSuccess: (wasEdit) => {
      setEditingTenantKey(null);
      setNewTenKey('');
      setNewTenLabel('');
      setNewTenIris(8);
      setNewTenGdoc('');
      setNewTenRaw('');
      setNewTenEmails('');
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      void qc.invalidateQueries({ queryKey: ['counters'] });
      onToast(
        'success',
        wasEdit
          ? `Tenant diperbarui di workspace ${tenantWs.toUpperCase()}`
          : `Tenant ditambahkan ke workspace ${tenantWs.toUpperCase()}`,
      );
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const removeTenantMut = useMutation({
    mutationFn: async (key: string) => {
      const wp = studioQ.data?.workspaceProfiles.find((w) => w.workspace === tenantWs);
      if (!wp) return;
      const nextTenants = (wp.tenants ?? []).filter((t) => t.key !== key);
      await updateStudioWorkspace(tenantWs, { ...wp, tenants: nextTenants });
      await syncCounters({ workspace: tenantWs, tenants: nextTenants.map((t) => t.key) });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      void qc.invalidateQueries({ queryKey: ['counters'] });
      onToast('success', `Tenant dihapus dari workspace ${tenantWs.toUpperCase()}`);
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const syncCounterMut = useMutation({
    mutationFn: () =>
      syncCounters({
        workspace: tenantWs,
        lastIrisCaseId: counterCaseID.trim(),
        ticketsByTenant: counterTickets,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['counters'] });
      onToast('success', `Shared counter ${tenantWs.toUpperCase()} berhasil disinkronkan`);
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const saveWazuhMut = useMutation({
    mutationFn: () =>
      saveWazuhConfig({
        ...wzForm,
        verifyTls: Boolean(wzForm.verifyTls),
        clearPassword: clearWzPassword,
      }),
    onSuccess: () => {
      setWzForm((prev) => ({ ...prev, password: '' }));
      setClearWzPassword(false);
      void qc.invalidateQueries({ queryKey: ['wazuh-config'] });
      onToast('success', 'Konfigurasi Wazuh & Indexer tersimpan');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const testWazuhMut = useMutation({
    mutationFn: () =>
      testWazuh({
        ...wzForm,
        verifyTls: Boolean(wzForm.verifyTls),
        clearPassword: clearWzPassword,
      }),
    onSuccess: (r) => {
      const msg = `Terhubung · ${(r.totalHits ?? 0).toLocaleString('id-ID')} alert (${r.indexPattern || wzForm.indexPattern})`;
      setWzTestResult({ ok: true, text: msg });
      onToast('success', msg);
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : 'Koneksi Wazuh gagal';
      setWzTestResult({ ok: false, text: msg });
      onToast('error', msg);
    },
  });

  const oauthCfgMut = useMutation({
    mutationFn: () => saveGoogleOAuthConfig({ clientId, clientSecret, redirectUri }),
    onSuccess: () => {
      setClientSecret('');
      void oauthQ.refetch();
      onToast('success', 'Konfigurasi Google OAuth2 tersimpan terenkripsi');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const secretMut = useMutation({
    mutationFn: () => putStudioSecret(secKey.trim(), secVal, secDesc.trim()),
    onSuccess: () => {
      setSecVal('');
      void secretsQ.refetch();
      void qc.invalidateQueries({ queryKey: ['health-matrix'] });
      onToast('success', `Secret "${secKey}" dienkripsi AES-256-GCM`);
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const gpuMut = useMutation({
    mutationFn: () =>
      upsertStudioGPU({
        id: gpuId.trim(),
        name: gpuName.trim(),
        baseUrl: gpuUrl.trim(),
        concurrencyLimit: gpuSlots,
        isActive: true,
        isDefault: gpuId.trim().toLowerCase() === 'a30',
        autoFailover: gpuAutoFailover,
        fallbackGpuId: gpuFallback.trim() || undefined,
      }),
    onSuccess: () => {
      setGpuId('');
      setGpuName('');
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      void qc.invalidateQueries({ queryKey: ['gpus'] });
      onToast('success', 'GPU host disimpan');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const delGpuMut = useMutation({
    mutationFn: deleteStudioGPU,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['studio-overview'] });
      void qc.invalidateQueries({ queryKey: ['gpus'] });
      onToast('success', 'GPU host dihapus');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const createUserMut = useMutation({
    mutationFn: () => createUser({ username: username.trim(), displayName: displayName.trim(), password, role }),
    onSuccess: () => {
      setUsername('');
      setDisplayName('');
      setPassword('');
      void qc.invalidateQueries({ queryKey: ['users'] });
      onToast('success', 'User baru berhasil dibuat');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const updateUserMut = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: { isActive?: boolean; role?: string } }) => updateUser(id, patch),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['users'] });
      onToast('success', 'Akun user diperbarui');
    },
  });

  const delUserMut = useMutation({
    mutationFn: deleteUser,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['users'] });
      onToast('info', 'User dihapus');
    },
    onError: (err) => onToast('error', (err as Error).message),
  });

  const configuredKeys = new Set((secretsQ.data?.items ?? []).map((s) => s.key));
  const fillSecretTemplate = (
    key:
      | 'iris_api_key'
      | 'soc_iris_api_key'
      | 'poc_iris_api_key'
      | 'smtp_config'
      | 'soc_smtp_config'
      | 'telegram_config'
      | 'abuseipdb_api_key'
      | 'virustotal_api_key'
      | 'plecoptera_api_key',
  ) => {
    setSecKey(key);
    switch (key) {
      case 'iris_api_key':
        setSecVal('');
        setSecDesc('DFIR-IRIS ASOC API Key (Bearer Token)');
        break;
      case 'soc_iris_api_key':
        setSecVal('');
        setSecDesc('DFIR-IRIS SOC API Key (Bearer Token)');
        break;
      case 'poc_iris_api_key':
        setSecVal('');
        setSecDesc('DFIR-IRIS POC API Key (Bearer Token)');
        break;
      case 'smtp_config':
        setSecVal(
          JSON.stringify(
            {
              host: 'smtp.gmail.com',
              port: 587,
              username: 'asoc@example.com',
              password: '',
              fromAddress: 'asoc@example.com',
              fromName: 'ASOC Mecoptera',
              useTls: false,
              recipientsByTenant: { 'tenant-a': ['soc-a@example.com'], 'tenant-b': ['soc-b@example.com'] },
            },
            null,
            2,
          ),
        );
        setSecDesc('Konfigurasi SMTP Email Klien ASOC');
        break;
      case 'soc_smtp_config':
        setSecVal(
          JSON.stringify(
            {
              host: 'smtp.gmail.com',
              port: 587,
              username: 'soc@example.com',
              password: '',
              fromAddress: 'soc@example.com',
              fromName: 'SOC Mecoptera',
              useTls: false,
              recipientsByTenant: {},
            },
            null,
            2,
          ),
        );
        setSecDesc('Konfigurasi SMTP Email Klien SOC');
        break;
      case 'telegram_config':
        setSecVal(JSON.stringify({ botToken: '', chatId: '' }, null, 2));
        setSecDesc('Telegram Bot Token & Chat ID Notifikasi');
        break;
      case 'abuseipdb_api_key':
        setSecVal('');
        setSecDesc('AbuseIPDB API Key (opsional — direct fallback)');
        break;
      case 'virustotal_api_key':
        setSecVal('');
        setSecDesc('VirusTotal API v3 Key (opsional — direct fallback)');
        break;
      case 'plecoptera_api_key':
        setSecVal('');
        setSecDesc('API Key Enrichment Platform Primary (dienkripsi AES-256-GCM)');
        break;
    }
  };

  const activeTenants = studioQ.data?.workspaceProfiles.find((w) => w.workspace === tenantWs)?.tenants ?? [];

  const NAV_TABS: Array<{ key: SettingsTab; label: string; sub: string; icon: typeof Sliders }> = [
    { key: 'runtime', label: tx('Workspace & Runtime', 'Workspace & Runtime'), sub: tx('Sandbox, URL service & Sheets', 'Sandbox, service URLs & Sheets'), icon: Sliders },
    { key: 'appearance', label: tx('Tampilan & Tema', 'Appearance & Theme'), sub: tx('Warna & animasi ASOC/SOC/POC', 'Colors & animations ASOC/SOC/POC'), icon: Palette },
    { key: 'tenants', label: tx('Tenant & Counter', 'Tenants & Counters'), sub: tx('Tambah/hapus tenant & tiket', 'Add/remove tenants & tickets'), icon: Building2 },
    { key: 'wazuh', label: tx('Wazuh & Indexer', 'Wazuh & Indexer'), sub: tx('OpenSearch auth & pola indeks', 'OpenSearch auth & index patterns'), icon: Activity },
    { key: 'socfeed', label: tx('SOC Feed (Dedup)', 'SOC Feed (Dedup)'), sub: tx('Export API v2.1, sync & tenant mapping', 'Export API v2.1, sync & tenant mapping'), icon: Layers },
    { key: 'vault', label: tx('Integrasi & Vault', 'Integrations & Vault'), sub: 'Google OAuth2 & AES-256-GCM', icon: Shield },
    { key: 'gpu', label: tx('GPU & Model AI', 'GPU & AI Models'), sub: tx('Node Ollama & default per GPU', 'Ollama nodes & defaults per GPU'), icon: Cpu },
    { key: 'users', label: tx('Manajemen User', 'User Management'), sub: tx('Akun analis, PP & hak akses', 'Analyst accounts, avatars & roles'), icon: Users },
  ];

  return (
    <div className="space-y-4">
      <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">{tx('Pengaturan', 'Settings')}</h1>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <aside className="lg:col-span-3 rounded-xl border border-[var(--line)] bg-[var(--surface)] p-2 space-y-1 shadow-[var(--shadow)]">
          {NAV_TABS.map((t) => {
            const Icon = t.icon;
            const active = tab === t.key;
            return (
              <button
                key={t.key}
                type="button"
                onClick={() => setTab(t.key)}
                className={`w-full text-left px-3 py-2.5 rounded-lg border flex items-start gap-2.5 transition-colors ${
                  active
                    ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)] text-[var(--ws-accent-text)]'
                    : 'bg-transparent border-transparent hover:bg-[var(--surface-hover)] text-[var(--text)]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                <div className="min-w-0">
                  <div className="text-xs font-bold">{t.label}</div>
                  <div className="text-xs text-[var(--muted)] mt-0.5">{t.sub}</div>
                </div>
              </button>
            );
          })}
        </aside>

        <div className="lg:col-span-9 space-y-4">
          {/* TAB: TAMPILAN & TEMA */}
          {tab === 'appearance' && (
            <WorkspaceAppearancePanel
              activeWorkspace={activeWorkspace}
              isDark={isDark}
              reducedEffects={reducedEffects}
              onToggleReducedEffects={onToggleReducedEffects}
              onSwitchWorkspace={onSwitchWorkspace}
              onToast={onToast}
            />
          )}

          {/* TAB 1: WORKSPACE & RUNTIME */}
          {tab === 'runtime' && (
            <div className="space-y-4">
              {/* Compact Horizontal Sub-Tabs */}
              <div
                role="tablist"
                aria-label="Sub-menu Workspace dan Runtime"
                className="flex items-center gap-1 overflow-x-auto p-1 rounded-xl bg-[var(--switch-track)] border border-[var(--line-strong)]"
              >
                {RUNTIME_SUB_TABS.map((st, idx) => {
                  const selected = runtimeSubTab === st.key;
                  return (
                    <button
                      key={st.key}
                      ref={(el) => {
                        runtimeTabRefs.current[idx] = el;
                      }}
                      type="button"
                      role="tab"
                      id={`runtime-tab-${st.key}`}
                      aria-selected={selected}
                      tabIndex={selected ? 0 : -1}
                      onClick={() => setRuntimeSubTab(st.key)}
                      onKeyDown={(e) => {
                        let nextIdx = idx;
                        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % RUNTIME_SUB_TABS.length;
                        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + RUNTIME_SUB_TABS.length) % RUNTIME_SUB_TABS.length;
                        else if (e.key === 'Home') nextIdx = 0;
                        else if (e.key === 'End') nextIdx = RUNTIME_SUB_TABS.length - 1;
                        else return;
                        e.preventDefault();
                        setRuntimeSubTab(RUNTIME_SUB_TABS[nextIdx].key);
                        runtimeTabRefs.current[nextIdx]?.focus();
                      }}
                      className={`relative shrink-0 h-[34px] px-3.5 rounded-lg border text-xs font-semibold transition-colors whitespace-nowrap ${
                        selected
                          ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)] shadow-xs after:content-[""] after:absolute after:inset-x-2.5 after:bottom-0 after:border-b-2 after:border-[var(--ws-accent)]'
                          : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
                      }`}
                    >
                      {st.label}
                    </button>
                  );
                })}
              </div>

              {runtimeSubTab === 'services' && (
                <div role="tabpanel" aria-labelledby="runtime-tab-services">
                  <SectionCard
                    title="Runtime Global & Koneksi Layanan"
                    action={
                      <button
                        type="button"
                        disabled={runtimeMut.isPending}
                        onClick={() => runtimeMut.mutate({ sandboxMode: !sandboxMode })}
                        className={`h-[34px] px-3.5 rounded-lg border text-xs font-semibold ${
                          sandboxMode
                            ? 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                            : 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
                        }`}
                      >
                        {sandboxMode ? 'Beralih ke LIVE Production' : 'Aktifkan Sandbox Global'}
                      </button>
                    }
                  >
                    <div className="space-y-4 text-xs">
                      {/* Row 1: Approval Deadline */}
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                        <label className="space-y-1">
                          <span className="font-semibold text-[var(--text-2)]">Deadline Approval (WIB)</span>
                          <input
                            type="text"
                            value={rtForm.approvalDeadlineWib}
                            onChange={(e) => setRtForm((p) => ({ ...p, approvalDeadlineWib: e.target.value }))}
                            className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                          />
                        </label>
                        <div className="sm:col-span-2 px-3 py-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] text-[11px] text-[var(--muted)]">
                          Mode saat ini:{' '}
                          <strong className={sandboxMode ? 'text-[var(--amber)]' : 'text-[var(--green)]'}>
                            {sandboxMode ? 'SANDBOX (Simulasi)' : 'LIVE Production'}
                          </strong>
                          {' · '}
                          Batas waktu approval otomatis harian mengikuti WIB di samping.
                        </div>
                      </div>

                      {/* Row 2: Unified DFIR-IRIS Connection per Workspace */}
                      {(() => {
                        const irisUrlVal =
                          irisWs === 'soc'
                            ? rtForm.socIrisBaseUrl
                            : irisWs === 'poc'
                              ? rtForm.pocIrisBaseUrl
                              : rtForm.irisBaseUrl;
                        const irisVerifyVal =
                          irisWs === 'soc'
                            ? rtForm.socIrisVerifyTls
                            : irisWs === 'poc'
                              ? rtForm.pocIrisVerifyTls
                              : rtForm.irisVerifyTls;
                        const activeResult = irisTestResults[irisWs];
                        return (
                          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3.5 space-y-3">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <div className="font-bold text-[var(--text)]">Koneksi DFIR-IRIS per Workspace</div>
                                <div className="text-[11px] text-[var(--muted)]">
                                  Pilih workspace untuk mengatur Base URL, TLS strict, dan menguji koneksi DFIR-IRIS.
                                </div>
                              </div>
                              <div
                                role="group"
                                aria-label="Pilih Workspace DFIR-IRIS"
                                className="inline-flex rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)] p-0.5 gap-0.5"
                              >
                                {(['asoc', 'soc', 'poc'] as const).map((ws) => {
                                  const configured =
                                    ws === 'soc'
                                      ? Boolean(rtForm.socIrisBaseUrl.trim())
                                      : ws === 'poc'
                                        ? Boolean(rtForm.pocIrisBaseUrl.trim())
                                        : Boolean(rtForm.irisBaseUrl.trim());
                                  const active = irisWs === ws;
                                  return (
                                    <button
                                      key={ws}
                                      type="button"
                                      aria-pressed={active}
                                      onClick={() => setIrisWs(ws)}
                                      className={`px-3 py-1 rounded-md text-xs font-semibold uppercase inline-flex items-center gap-1.5 transition-colors ${wsSwitchBtnClass(
                                        ws,
                                        active,
                                      )}`}
                                    >
                                      <span>{ws}</span>
                                      {configured && (
                                        <span className="text-[10px] font-mono-tabular opacity-80" title="URL terisi">
                                          ✓
                                        </span>
                                      )}
                                    </button>
                                  );
                                })}
                              </div>
                            </div>

                            <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
                              <label className="md:col-span-9 space-y-1">
                                <span className="font-semibold text-[var(--text-2)]">
                                  DFIR-IRIS {irisWs.toUpperCase()} Base URL
                                </span>
                                <input
                                  type="text"
                                  value={irisUrlVal}
                                  onChange={(e) => {
                                    const val = e.target.value;
                                    setRtForm((p) =>
                                      irisWs === 'soc'
                                        ? { ...p, socIrisBaseUrl: val }
                                        : irisWs === 'poc'
                                          ? { ...p, pocIrisBaseUrl: val }
                                          : { ...p, irisBaseUrl: val },
                                    );
                                  }}
                                  placeholder={`https://iris-${irisWs}.example.com`}
                                  className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                                />
                              </label>
                              <div className="md:col-span-3">
                                <button
                                  type="button"
                                  disabled={testingIrisWs !== null}
                                  onClick={() => void handleTestIris(irisWs)}
                                  className="w-full h-[36px] inline-flex items-center justify-center gap-1.5 px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs font-semibold text-[var(--ws-accent-text)] hover:opacity-90 disabled:opacity-50"
                                >
                                  <PlugZap className="w-3.5 h-3.5" />
                                  {testingIrisWs === irisWs ? 'Menguji...' : `Test IRIS ${irisWs.toUpperCase()}`}
                                </button>
                              </div>
                            </div>

                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <label className="inline-flex items-center gap-2 cursor-pointer text-xs text-[var(--text-2)]">
                                <input
                                  type="checkbox"
                                  checked={irisVerifyVal}
                                  onChange={(e) => {
                                    const checked = e.target.checked;
                                    setRtForm((p) =>
                                      irisWs === 'soc'
                                        ? { ...p, socIrisVerifyTls: checked }
                                        : irisWs === 'poc'
                                          ? { ...p, pocIrisVerifyTls: checked }
                                          : { ...p, irisVerifyTls: checked },
                                    );
                                    setIrisTestResults((prev) => ({ ...prev, [irisWs]: undefined }));
                                  }}
                                />
                                <span>Verifikasi Sertifikat TLS ({irisWs.toUpperCase()} HTTPS Strict)</span>
                              </label>
                              <span className="text-[11px] text-[var(--muted)]">
                                Nonaktifkan bila memakai IP internal atau sertifikat self-signed.
                              </span>
                            </div>

                            {activeResult && (
                              <div
                                className={`text-[11px] font-mono-tabular px-2.5 py-1.5 rounded-lg border ${
                                  activeResult.ok
                                    ? 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                                    : 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
                                }`}
                              >
                                {activeResult.ok
                                  ? `Terhubung · DFIR-IRIS ${activeResult.apiVersion.toUpperCase()} (${activeResult.irisVersion || 'OK'}) · ${activeResult.latencyMs} ms`
                                  : activeResult.error || `Koneksi IRIS ${irisWs.toUpperCase()} gagal`}
                              </div>
                            )}
                          </div>
                        );
                      })()}

                      {/* Row 2b: Enrichment Platform (Primary + Fallback, modular & vendor-neutral) */}
                      <div className="rounded-lg border border-[var(--ws-accent-line)] bg-[var(--surface)] overflow-hidden">
                        <div className="p-3.5 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--line)]">
                          <div>
                            <div className="text-xs font-bold text-[var(--text)]">Enrichment Platform</div>
                            <div className="text-[11px] text-[var(--muted)]">
                              Sumber threat intelligence untuk IP, File Hash, dan CVE. API key dikelola di tab{' '}
                              <span className="font-mono-tabular font-semibold">Integrasi &amp; Vault</span>.
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() =>
                                setRtForm((p) => ({
                                  ...p,
                                  plecopteraLookupMode: 'auto',
                                  plecopteraIpSources: 'abuseipdb,ipapi_is,shodan_internetdb,virustotal',
                                  plecopteraHashSources: 'circl_hashlookup,malwarebazaar,threatfox,virustotal',
                                  plecopteraCveSources: 'nvd_cve,cisa_kev,first_epss,mitre_cwe',
                                }))
                              }
                              className="h-[32px] inline-flex items-center gap-1 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold text-[var(--text-2)]"
                            >
                              <RotateCcw className="w-3 h-3" />
                              Reset Default
                            </button>
                            <button
                              type="button"
                              disabled={testingPlec}
                              onClick={() => void handleTestPlecoptera()}
                              className="h-[32px] inline-flex items-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-[11px] font-semibold disabled:opacity-60"
                            >
                              <PlugZap className="w-3.5 h-3.5" />
                              {testingPlec ? 'Menguji...' : 'Test Koneksi'}
                            </button>
                          </div>
                        </div>

                        {/* Primary platform */}
                        <div className="p-3.5 space-y-3">
                          <div className="flex items-center gap-2">
                            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]">
                              Primary
                            </span>
                            <span className="text-[11px] text-[var(--muted)]">
                              Platform CTI utama (IP, Hash &amp; CVE batch query)
                            </span>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                            <label className="space-y-1">
                              <span className="font-semibold text-[var(--text-2)]">API Base URL</span>
                              <input
                                type="text"
                                placeholder="http://host:8000"
                                value={rtForm.plecopteraApiUrl}
                                onChange={(e) => setRtForm((p) => ({ ...p, plecopteraApiUrl: e.target.value }))}
                                className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                              />
                            </label>
                            <label className="space-y-1">
                              <span className="font-semibold text-[var(--text-2)]">Lookup Mode</span>
                              <select
                                value={rtForm.plecopteraLookupMode}
                                onChange={(e) => setRtForm((p) => ({ ...p, plecopteraLookupMode: e.target.value }))}
                                className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                              >
                                <option value="auto">auto (cache → live)</option>
                                <option value="cache_only">cache_only (0 kuota)</option>
                                <option value="force_refresh">force_refresh (selalu live)</option>
                              </select>
                            </label>
                            <label className="space-y-1">
                              <span className="font-semibold text-[var(--text-2)]">
                                Analyst Email <span className="font-normal text-[var(--muted)]">· Global Key saja</span>
                              </span>
                              <input
                                type="text"
                                placeholder="kosongkan untuk Personal Key"
                                value={rtForm.plecopteraAnalystEmail}
                                onChange={(e) => setRtForm((p) => ({ ...p, plecopteraAnalystEmail: e.target.value }))}
                                className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                              />
                            </label>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                            <label className="space-y-1">
                              <span className="font-semibold text-[var(--text-2)]">IP Sources</span>
                              <input
                                type="text"
                                value={rtForm.plecopteraIpSources}
                                onChange={(e) => setRtForm((p) => ({ ...p, plecopteraIpSources: e.target.value }))}
                                className="w-full h-[34px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[11px]"
                              />
                            </label>
                            <label className="space-y-1">
                              <span className="font-semibold text-[var(--text-2)]">Hash Sources</span>
                              <input
                                type="text"
                                value={rtForm.plecopteraHashSources}
                                onChange={(e) => setRtForm((p) => ({ ...p, plecopteraHashSources: e.target.value }))}
                                className="w-full h-[34px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[11px]"
                              />
                            </label>
                            <label className="space-y-1">
                              <span className="font-semibold text-[var(--text-2)]">CVE Sources</span>
                              <input
                                type="text"
                                value={rtForm.plecopteraCveSources}
                                onChange={(e) => setRtForm((p) => ({ ...p, plecopteraCveSources: e.target.value }))}
                                className="w-full h-[34px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[11px]"
                              />
                            </label>
                          </div>

                          {plecTestResult && (
                            <div
                              className={`rounded-lg border px-3 py-2 text-xs font-mono-tabular ${
                                plecTestResult.ok
                                  ? 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                                  : 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
                              }`}
                            >
                              {plecTestResult.ok
                                ? `Terhubung · ${plecTestResult.analystEmail || '-'} (role: ${plecTestResult.analystRole || '-'}) · Provider aktif: ${plecTestResult.activeProviders ?? 0}/${plecTestResult.totalProviders ?? 0} · ${plecTestResult.latencyMs} ms`
                                : plecTestResult.error || 'Koneksi Enrichment Platform gagal'}
                              {plecTestResult.ok && plecTestResult.analystRole === 'viewer' && (
                                <span className="block text-[var(--amber)] mt-0.5">
                                  Peringatan: role viewer tidak bisa POST batch query; Mecoptera otomatis memakai shortcut GET.
                                </span>
                              )}
                            </div>
                          )}
                        </div>

                        {/* Fallback platform (1 API URL only, zero redundant Web URL) */}
                        <div className="p-3.5 border-t border-[var(--line)] bg-[var(--surface-2)]/50 space-y-2.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider bg-[var(--surface)] text-[var(--muted)] border border-[var(--line-strong)]">
                              Fallback
                            </span>
                            <span className="text-[11px] text-[var(--muted)]">
                              Otomatis aktif hanya jika Primary kosong atau tidak dapat dijangkau
                            </span>
                          </div>
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-center">
                            <label className="space-y-1 md:col-span-2">
                              <span className="font-semibold text-[var(--text-2)]">Fallback API URL</span>
                              <input
                                type="text"
                                placeholder="http://host:8899 (kosongkan jika tidak dipakai)"
                                value={rtForm.ipIntelUrl}
                                onChange={(e) => setRtForm((p) => ({ ...p, ipIntelUrl: e.target.value }))}
                                className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                              />
                            </label>
                            <div className="text-[11px] text-[var(--muted)] pt-3 md:pt-4">
                              Seluruh intelijen ditampilkan inline di Mecoptera tanpa redirect ke Web UI eksternal.
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Row 3: Gotenberg PDF */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 items-end">
                        <label className="space-y-1">
                          <span className="font-semibold text-[var(--text-2)]">Gotenberg PDF URL</span>
                          <input
                            type="text"
                            value={rtForm.gotenbergUrl}
                            onChange={(e) => setRtForm((p) => ({ ...p, gotenbergUrl: e.target.value }))}
                            className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                          />
                        </label>
                        <div className="flex md:justify-end">
                          <button
                            type="button"
                            disabled={runtimeMut.isPending}
                            onClick={() => runtimeMut.mutate(rtForm)}
                            className="h-[36px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                          >
                            <Save className="w-3.5 h-3.5" />
                            Simpan Runtime
                          </button>
                        </div>
                      </div>
                    </div>
                  </SectionCard>
                </div>
              )}

              {runtimeSubTab === 'retention' && (
                <div role="tabpanel" aria-labelledby="runtime-tab-retention">
                  <SectionCard
                    title="Auto-Retention Database"
                    subtitle="Atur pembersihan otomatis payload step AI & raw alert run yang sudah selesai agar ukuran PostgreSQL tetap ramping."
                  >
                    <div className="space-y-3 text-xs">
                      <label className="flex items-center justify-between gap-3 p-3 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] cursor-pointer">
                        <div>
                          <div className="font-semibold text-[var(--text)]">Aktifkan Pembersihan Otomatis</div>
                          <div className="text-[11px] text-[var(--muted)] mt-0.5">
                            Sweep otomatis berjalan setelah startup dan sesuai interval jam di bawah. Arsip laporan (<code>history_entries</code>), indeks actor (<code>case_indicators</code>), dan <code>audit_logs</code> tetap dipertahankan utuh.
                          </div>
                        </div>
                        <input
                          type="checkbox"
                          checked={rtForm.autoRetentionEnabled}
                          onChange={(e) => setRtForm((p) => ({ ...p, autoRetentionEnabled: e.target.checked }))}
                          className="w-4 h-4 shrink-0"
                        />
                      </label>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <label className="space-y-1">
                          <span className="font-semibold text-[var(--text-2)]">Retensi Step Payload (Hari)</span>
                          <input
                            type="number"
                            min={1}
                            max={3650}
                            value={rtForm.stepPayloadRetentionDays}
                            onChange={(e) =>
                              setRtForm((p) => ({
                                ...p,
                                stepPayloadRetentionDays: Math.min(3650, Math.max(1, Number(e.target.value) || 30)),
                              }))
                            }
                            className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="font-semibold text-[var(--text-2)]">Retensi Raw Alert Run Final (Hari)</span>
                          <input
                            type="number"
                            min={1}
                            max={3650}
                            value={rtForm.rawAlertRetentionDays}
                            onChange={(e) =>
                              setRtForm((p) => ({
                                ...p,
                                rawAlertRetentionDays: Math.min(3650, Math.max(1, Number(e.target.value) || 30)),
                              }))
                            }
                            className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="font-semibold text-[var(--text-2)]">Interval Sweep Otomatis (Jam)</span>
                          <input
                            type="number"
                            min={1}
                            max={168}
                            value={rtForm.retentionSweepHours}
                            onChange={(e) =>
                              setRtForm((p) => ({
                                ...p,
                                retentionSweepHours: Math.min(168, Math.max(1, Number(e.target.value) || 6)),
                              }))
                            }
                            className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                          />
                        </label>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <button
                          type="button"
                          disabled={runtimeMut.isPending}
                          onClick={() => runtimeMut.mutate(rtForm)}
                          className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                        >
                          <Save className="w-3.5 h-3.5" />
                          Simpan Pengaturan Retensi
                        </button>
                        <button
                          type="button"
                          disabled={pruneNowMut.isPending}
                          onClick={() => pruneNowMut.mutate()}
                          className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] font-semibold"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          {pruneNowMut.isPending ? 'Membersihkan...' : 'Jalankan Prune Sekarang'}
                        </button>
                      </div>
                    </div>
                  </SectionCard>
                </div>
              )}

              {runtimeSubTab === 'drive' && (
                <div role="tabpanel" aria-labelledby="runtime-tab-drive">
                  <SectionCard
                    title={`Penyimpanan Google Drive — Laporan & Alert JSON (${storageWs.toUpperCase()})`}
                    action={
                      <div className="inline-flex rounded-lg border border-[var(--line-strong)] bg-[var(--switch-track)] p-0.5 gap-0.5 text-xs">
                        {(['asoc', 'soc', 'poc'] as const).map((ws) => (
                          <button
                            key={ws}
                            type="button"
                            aria-pressed={storageWs === ws}
                            onClick={() => setStorageWs(ws)}
                            className={`px-3 py-1 rounded-md font-semibold uppercase transition-colors ${wsSwitchBtnClass(
                              ws,
                              storageWs === ws,
                            )}`}
                          >
                            {ws}
                          </button>
                        ))}
                      </div>
                    }
                  >
                <div className="space-y-4 text-xs">
                  <div className="px-3 py-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)] flex items-start gap-2">
                    <FolderOpen className="w-4 h-4 shrink-0 text-[var(--ws-accent-text)] mt-0.5" />
                    <div>
                      Isi dengan <b>Folder ID</b> atau langsung tempel <b>URL Folder Google Drive</b>. Jika tenant di tab{' '}
                      <b>Tenant &amp; Counter</b> tidak memiliki folder khusus, pengiriman akan memakai folder fallback ini. Untuk mengedit
                      struktur isi laporan atau CSS PDF, buka <b>Pipeline Studio → Prompt &amp; Template / CSS PDF</b>.
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="font-semibold text-[var(--text-2)] flex items-center justify-between gap-2">
                        <span>Folder Fallback Laporan (Drive ID / URL)</span>
                        {extractGoogleId(driveReportFolderId) && (
                          <a
                            href={`https://drive.google.com/drive/folders/${encodeURIComponent(extractGoogleId(driveReportFolderId))}`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[11px] text-[var(--ws-accent-text)] hover:underline"
                          >
                            Buka Folder <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </span>
                      <input
                        type="text"
                        value={driveReportFolderId}
                        onChange={(e) => setDriveReportFolderId(e.target.value)}
                        placeholder="https://drive.google.com/drive/folders/... atau ID folder"
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>

                    <label className="space-y-1">
                      <span className="font-semibold text-[var(--text-2)] flex items-center justify-between gap-2">
                        <span>Folder Fallback Alert JSON (Drive ID / URL)</span>
                        {extractGoogleId(driveRawFolderId) && (
                          <a
                            href={`https://drive.google.com/drive/folders/${encodeURIComponent(extractGoogleId(driveRawFolderId))}`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[11px] text-[var(--ws-accent-text)] hover:underline"
                          >
                            Buka Folder <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </span>
                      <input
                        type="text"
                        value={driveRawFolderId}
                        onChange={(e) => setDriveRawFolderId(e.target.value)}
                        placeholder="https://drive.google.com/drive/folders/... atau ID folder"
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>

                    <label className="space-y-1">
                      <span className="font-semibold text-[var(--text-2)]">Format File Laporan di Drive</span>
                      <select
                        value={driveReportFormat}
                        onChange={(e) => setDriveReportFormat(e.target.value as DriveReportFormat)}
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-semibold"
                      >
                        <option value="gdoc">Google Docs (Editable GDoc — Default)</option>
                        <option value="pdf">PDF (ACAD CSIRT via Gotenberg)</option>
                        <option value="docx">Microsoft Word (.docx)</option>
                        <option value="markdown">Markdown Mentah (.md)</option>
                      </select>
                    </label>

                    <label className="space-y-1">
                      <span className="font-semibold text-[var(--text-2)]">Template Nama File Laporan</span>
                      <input
                        type="text"
                        value={driveReportFileName}
                        onChange={(e) => setDriveReportFileName(e.target.value)}
                        placeholder="{{ticket}} - {{case_name}}"
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>

                    <label className="md:col-span-2 space-y-1">
                      <span className="font-semibold text-[var(--text-2)]">Template Nama File Raw Alert JSON</span>
                      <input
                        type="text"
                        value={driveRawFileName}
                        onChange={(e) => setDriveRawFileName(e.target.value)}
                        placeholder="{{ticket}} - {{case_name}}.json"
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-[var(--muted)] mr-1">Variabel nama file:</span>
                    {DRIVE_FILENAME_VARS.map((v) => (
                      <button
                        key={v}
                        type="button"
                        onClick={() => setDriveReportFileName((prev) => (prev ? `${prev} ${v}` : v))}
                        className="px-2 py-0.5 rounded-md border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] font-mono-tabular text-[11px]"
                        title={`Sisipkan ${v} ke nama file laporan`}
                      >
                        {v}
                      </button>
                    ))}
                  </div>

                  <div>
                    <button
                      type="button"
                      disabled={saveDriveMut.isPending}
                      onClick={() => saveDriveMut.mutate()}
                      className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                    >
                      <Save className="w-3.5 h-3.5" />
                      {saveDriveMut.isPending ? 'Menyimpan...' : `Simpan Penyimpanan Drive (${storageWs.toUpperCase()})`}
                    </button>
                  </div>
                </div>
              </SectionCard>
                </div>
              )}

              {runtimeSubTab === 'sheets' && (
                <div role="tabpanel" aria-labelledby="runtime-tab-sheets">
                  <SectionCard
                    title={`Google Sheets Tracker & Kolom Fleksibel (${storageWs.toUpperCase()})`}
                    action={
                      <div className="inline-flex rounded-lg border border-[var(--line-strong)] bg-[var(--switch-track)] p-0.5 gap-0.5 text-xs">
                        {(['asoc', 'soc', 'poc'] as const).map((ws) => (
                          <button
                            key={ws}
                            type="button"
                            aria-pressed={storageWs === ws}
                            onClick={() => setStorageWs(ws)}
                            className={`px-3 py-1 rounded-md font-semibold uppercase transition-colors ${wsSwitchBtnClass(
                              ws,
                              storageWs === ws,
                            )}`}
                          >
                            {ws}
                          </button>
                        ))}
                      </div>
                    }
                  >
                <div className="space-y-4 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                    <label className="sm:col-span-2 space-y-1">
                      <span className="font-semibold text-[var(--text-2)] flex items-center justify-between gap-2">
                        <span>Spreadsheet ID / URL Google Sheets</span>
                        {extractGoogleId(sheetId) && (
                          <a
                            href={`https://docs.google.com/spreadsheets/d/${encodeURIComponent(extractGoogleId(sheetId))}`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[11px] text-[var(--ws-accent-text)] hover:underline"
                          >
                            Buka Sheet <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </span>
                      <input
                        type="text"
                        value={sheetId}
                        onChange={(e) => setSheetId(e.target.value)}
                        placeholder="https://docs.google.com/spreadsheets/d/... atau Spreadsheet ID"
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="font-semibold text-[var(--text-2)]">Nama Tab Sheet</span>
                      <input
                        type="text"
                        value={sheetName}
                        onChange={(e) => setSheetName(e.target.value)}
                        placeholder="MTTD"
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>
                  </div>

                  {/* Dynamic Column Builder */}
                  <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-bold text-[var(--text)]">
                        <Table2 className="w-4 h-4 text-[var(--ws-accent-text)]" />
                        <span>Struktur Kolom Sheet ({sheetCols.length} Kolom)</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            const next = DEFAULT_MTTD_COLUMNS.map((c) => ({ ...c }));
                            setSheetCols(next);
                            setSheetSortColIdx(5);
                            setSheetSortOrder('ASCENDING');
                          }}
                          className="h-8 inline-flex items-center gap-1 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold"
                        >
                          <RotateCcw className="w-3 h-3" />
                          Reset 7 Kolom Default
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setSheetCols((prev) => [
                              ...prev,
                              {
                                id: `col_${Date.now().toString(36)}`,
                                header: `Kolom ${prev.length + 1}`,
                                source: 'ticket_number',
                                template: '',
                              },
                            ])
                          }
                          className="h-8 inline-flex items-center gap-1 px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-[11px] font-semibold"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Tambah Kolom
                        </button>
                      </div>
                    </div>

                    <div className="space-y-1.5 max-h-[340px] overflow-y-auto overscroll-contain pr-1">
                      {sheetCols.map((col, idx) => (
                        <div
                          key={`${col.id}-${idx}`}
                          className="grid grid-cols-1 lg:grid-cols-12 gap-2 items-center p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)]"
                        >
                          <div className="lg:col-span-1 flex items-center gap-1.5 font-mono-tabular font-bold text-[var(--ws-accent-text)]">
                            <span className="inline-flex items-center justify-center w-6 h-6 rounded bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)]">
                              {colIndexToLetter(idx + 1)}
                            </span>
                          </div>
                          <div className="lg:col-span-3">
                            <input
                              type="text"
                              value={col.header}
                              onChange={(e) =>
                                setSheetCols((prev) =>
                                  prev.map((c, i) => (i === idx ? { ...c, header: e.target.value } : c)),
                                )
                              }
                              placeholder="Nama Header (Baris 1)"
                              className="w-full h-8 px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-semibold"
                            />
                          </div>
                          <div className={col.source === 'custom' ? 'lg:col-span-3' : 'lg:col-span-6'}>
                            <select
                              value={col.source}
                              onChange={(e) => {
                                const nextSrc = e.target.value;
                                const srcMeta = SHEET_FIELD_SOURCES.find((s) => s.value === nextSrc);
                                setSheetCols((prev) =>
                                  prev.map((c, i) =>
                                    i === idx
                                      ? {
                                          ...c,
                                          source: nextSrc,
                                          header:
                                            !c.header || c.header.startsWith('Kolom ')
                                              ? srcMeta?.label || c.header
                                              : c.header,
                                        }
                                      : c,
                                  ),
                                );
                              }}
                              className="w-full h-8 px-2 rounded border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
                            >
                              {SHEET_FIELD_SOURCES.map((src) => (
                                <option key={src.value} value={src.value}>
                                  {src.label} ({src.value})
                                </option>
                              ))}
                            </select>
                          </div>
                          {col.source === 'custom' && (
                            <div className="lg:col-span-3">
                              <input
                                type="text"
                                value={col.template || ''}
                                onChange={(e) =>
                                  setSheetCols((prev) =>
                                    prev.map((c, i) => (i === idx ? { ...c, template: e.target.value } : c)),
                                  )
                                }
                                placeholder="{{ticket_number}} ({{primary_ip}})"
                                className="w-full h-8 px-2.5 rounded border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[11px]"
                              />
                            </div>
                          )}
                          <div className="lg:col-span-2 flex items-center justify-end gap-1">
                            <button
                              type="button"
                              disabled={idx === 0}
                              onClick={() =>
                                setSheetCols((prev) => {
                                  if (idx === 0) return prev;
                                  const next = [...prev];
                                  [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
                                  return next;
                                })
                              }
                              title="Geser ke atas / kiri"
                              className="p-1.5 rounded border border-[var(--line)] hover:bg-[var(--surface-hover)] disabled:opacity-35"
                            >
                              <ArrowUp className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={idx === sheetCols.length - 1}
                              onClick={() =>
                                setSheetCols((prev) => {
                                  if (idx >= prev.length - 1) return prev;
                                  const next = [...prev];
                                  [next[idx + 1], next[idx]] = [next[idx], next[idx + 1]];
                                  return next;
                                })
                              }
                              title="Geser ke bawah / kanan"
                              className="p-1.5 rounded border border-[var(--line)] hover:bg-[var(--surface-hover)] disabled:opacity-35"
                            >
                              <ArrowDown className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={sheetCols.length <= 1}
                              onClick={() =>
                                setSheetCols((prev) => {
                                  if (prev.length <= 1) return prev;
                                  if (sheetSortColIdx === idx) setSheetSortColIdx(-1);
                                  else if (sheetSortColIdx > idx) setSheetSortColIdx(sheetSortColIdx - 1);
                                  return prev.filter((_, i) => i !== idx);
                                })
                              }
                              title="Hapus kolom"
                              className="p-1.5 rounded border border-[var(--rose-line)] text-[var(--rose)] hover:bg-[var(--rose-bg)] disabled:opacity-35"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>

                    {/* Sort options */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                      <label className="space-y-1">
                        <span className="font-semibold text-[var(--text-2)]">Urutkan Otomatis Berdasarkan Kolom</span>
                        <select
                          value={sheetSortColIdx}
                          onChange={(e) => setSheetSortColIdx(Number(e.target.value))}
                          className="w-full h-8 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs"
                        >
                          <option value={-1}>Nonaktifkan Sort Otomatis</option>
                          {sheetCols.map((c, idx) => (
                            <option key={`${c.id}-sort-${idx}`} value={idx}>
                              Kolom {colIndexToLetter(idx + 1)}: {c.header || c.source}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="space-y-1">
                        <span className="font-semibold text-[var(--text-2)]">Arah Pengurutan</span>
                        <select
                          value={sheetSortOrder}
                          disabled={sheetSortColIdx < 0}
                          onChange={(e) => setSheetSortOrder(e.target.value as SheetSortOrder)}
                          className="w-full h-8 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs disabled:opacity-50"
                        >
                          <option value="ASCENDING">Ascending (A→Z / Lama→Baru)</option>
                          <option value="DESCENDING">Descending (Z→A / Baru→Lama)</option>
                          <option value="NONE">NONE (Hanya Append)</option>
                        </select>
                      </label>
                    </div>
                  </div>

                  {/* Live Preview Row */}
                  <div className="space-y-1">
                    <div className="text-[11px] font-semibold text-[var(--muted)]">
                      Pratinjau Struktur Baris Sheet ({sheetName || 'MTTD'}!A:{colIndexToLetter(sheetCols.length)})
                    </div>
                    <div className="overflow-x-auto border border-[var(--line)] rounded-lg bg-[var(--surface)]">
                      <table className="w-full text-[11px] border-collapse">
                        <thead>
                          <tr className="bg-[var(--surface-2)] border-b border-[var(--line)] text-left">
                            {sheetCols.map((c, idx) => (
                              <th key={`${c.id}-hdr-${idx}`} className="py-1.5 px-2.5 font-bold whitespace-nowrap">
                                <span className="text-[var(--muted)] mr-1">{colIndexToLetter(idx + 1)}:</span>
                                {c.header || `Kolom ${idx + 1}`}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          <tr className="text-[var(--text-2)] font-mono-tabular">
                            {sheetCols.map((c, idx) => (
                              <td key={`${c.id}-val-${idx}`} className="py-1.5 px-2.5 whitespace-nowrap max-w-[200px] truncate">
                                {renderSampleColumnCell(c)}
                              </td>
                            ))}
                          </tr>
                        </tbody>
                      </table>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={saveSheetMut.isPending}
                      onClick={() => saveSheetMut.mutate()}
                      className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                    >
                      <Save className="w-3.5 h-3.5" />
                      {saveSheetMut.isPending ? 'Menyimpan...' : `Simpan Konfigurasi Sheets (${storageWs.toUpperCase()})`}
                    </button>
                    <button
                      type="button"
                      disabled={syncHeadersMut.isPending}
                      onClick={() => syncHeadersMut.mutate()}
                      className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] font-semibold"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${syncHeadersMut.isPending ? 'animate-spin' : ''}`} />
                      {syncHeadersMut.isPending ? 'Menyinkronkan...' : 'Sinkron Header ke Baris 1 Sheet'}
                    </button>
                  </div>
                </div>
              </SectionCard>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: TENANT & COUNTER */}
          {tab === 'tenants' && (
            <>
              <SectionCard
                title={`Daftar Tenant & Routing ${tenantWs.toUpperCase()}`}
                action={
                  <div className="inline-flex rounded-lg border border-[var(--line-strong)] bg-[var(--switch-track)] p-0.5 gap-0.5 text-xs">
                    {(['asoc', 'soc', 'poc'] as const).map((ws) => (
                      <button
                        key={ws}
                        type="button"
                        aria-pressed={tenantWs === ws}
                        onClick={() => {
                          setTenantWs(ws);
                          setEditingTenantKey(null);
                          setNewTenKey('');
                          setNewTenLabel('');
                          setNewTenIris(8);
                          setNewTenGdoc('');
                          setNewTenRaw('');
                          setNewTenEmails('');
                        }}
                        className={`px-3 py-1 rounded-md font-semibold uppercase transition-colors ${wsSwitchBtnClass(
                          ws,
                          tenantWs === ws,
                        )}`}
                      >
                        {ws}
                      </button>
                    ))}
                  </div>
                }
              >
                <div className="space-y-4">
                  {tenantWs === 'soc' && (
                    <div className="px-3 py-2 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs text-[var(--ws-accent-text)]">
                      Workspace SOC terhubung ke DFIR-IRIS SOC &amp; Email SMTP SOC (tidak mengirim ke Google Docs / Drive / Google Sheets).
                    </div>
                  )}
                  {tenantWs === 'poc' && (
                    <div className="px-3 py-2 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-xs text-[var(--ws-accent-text)]">
                      Workspace POC memiliki daftar tenant, counter tiket, DFIR-IRIS POC, folder Google Drive, dan Google Sheets terpisah dari ASOC (Wazuh &amp; SMTP mengikuti ASOC).
                    </div>
                  )}

                  <div className="overflow-x-auto border border-[var(--line)] rounded-xl">
                    <table className="w-full text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-[var(--line)] bg-[var(--surface-2)] text-left text-[var(--muted)]">
                          <th className="py-2.5 px-3">Key</th>
                          <th className="py-2.5 px-3">Label</th>
                          <th className="py-2.5 px-3">IRIS Customer</th>
                          <th className="py-2.5 px-3">Email Penerima</th>
                          {tenantWs !== 'soc' && <th className="py-2.5 px-3">Folder GDoc / Raw</th>}
                          <th className="py-2.5 px-3 text-right">Aksi</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--line)]">
                        {activeTenants.length === 0 ? (
                          <tr>
                            <td
                              colSpan={tenantWs !== 'soc' ? 6 : 5}
                              className="py-5 px-3 text-center text-[var(--muted)]"
                            >
                              Belum ada tenant di workspace {tenantWs.toUpperCase()}. Tambahkan lewat form di bawah.
                            </td>
                          </tr>
                        ) : (
                          activeTenants.map((t) => (
                            <tr key={t.key} className="hover:bg-[var(--surface-hover)]">
                              <td className="py-2.5 px-3 font-mono-tabular font-bold">{t.key}</td>
                              <td className="py-2.5 px-3 font-semibold">{t.label}</td>
                              <td className="py-2.5 px-3 font-mono-tabular">#{t.irisCustomerId}</td>
                              <td className="py-2.5 px-3 font-mono-tabular text-[var(--muted)] max-w-xs truncate">
                                {(t.emails ?? []).length > 0 ? (t.emails ?? []).join(', ') : '(dari IRIS Customer / SMTP Vault)'}
                              </td>
                              {tenantWs !== 'soc' && (
                                <td className="py-2.5 px-3 font-mono-tabular text-[var(--muted)] max-w-xs truncate">
                                  <div className="flex items-center gap-1.5 flex-wrap">
                                    {t.gdocFolderId ? (
                                      <a
                                        href={`https://drive.google.com/drive/folders/${encodeURIComponent(extractGoogleId(t.gdocFolderId))}`}
                                        target="_blank"
                                        rel="noreferrer"
                                        className="inline-flex items-center gap-1 text-[var(--ws-accent-text)] hover:underline"
                                        title={`Laporan Drive Folder: ${t.gdocFolderId}`}
                                      >
                                        Laporan <ExternalLink className="w-3 h-3" />
                                      </a>
                                    ) : (
                                      <span>-</span>
                                    )}
                                    <span>/</span>
                                    {t.rawFolderId ? (
                                      <a
                                        href={`https://drive.google.com/drive/folders/${encodeURIComponent(extractGoogleId(t.rawFolderId))}`}
                                        target="_blank"
                                        rel="noreferrer"
                                        className="inline-flex items-center gap-1 text-[var(--ws-accent-text)] hover:underline"
                                        title={`Raw JSON Folder: ${t.rawFolderId}`}
                                      >
                                        Raw <ExternalLink className="w-3 h-3" />
                                      </a>
                                    ) : (
                                      <span>-</span>
                                    )}
                                  </div>
                                </td>
                              )}
                              <td className="py-2.5 px-3 text-right">
                                <div className="inline-flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    title={`Edit tenant ${t.label}`}
                                    onClick={() => {
                                      setEditingTenantKey(t.key);
                                      setNewTenKey(t.key);
                                      setNewTenLabel(t.label);
                                      setNewTenIris(t.irisCustomerId);
                                      setNewTenEmails((t.emails ?? []).join(', '));
                                      setNewTenGdoc(t.gdocFolderId || '');
                                      setNewTenRaw(t.rawFolderId || '');
                                    }}
                                    className="p-1.5 rounded-lg border border-[var(--line-strong)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
                                  >
                                    <Pencil className="w-3.5 h-3.5" />
                                  </button>
                                  <button
                                    type="button"
                                    title={`Hapus tenant ${t.label}`}
                                    onClick={() => {
                                      if (window.confirm(`Hapus tenant ${t.label} dari ${tenantWs.toUpperCase()}?`)) {
                                        if (editingTenantKey === t.key) {
                                          setEditingTenantKey(null);
                                          setNewTenKey('');
                                          setNewTenLabel('');
                                          setNewTenGdoc('');
                                          setNewTenRaw('');
                                          setNewTenEmails('');
                                        }
                                        removeTenantMut.mutate(t.key);
                                      }
                                    }}
                                    className="p-1.5 rounded-lg border border-[var(--rose-line)] text-[var(--rose)] hover:bg-[var(--rose-bg)]"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>

                  <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-4 space-y-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-bold text-[var(--text)]">
                        {editingTenantKey
                          ? `Edit Tenant ${editingTenantKey} (${tenantWs.toUpperCase()})`
                          : `Tambah / Perbarui Tenant ${tenantWs.toUpperCase()}`}
                      </div>
                      {editingTenantKey && (
                        <button
                          type="button"
                          onClick={() => {
                            setEditingTenantKey(null);
                            setNewTenKey('');
                            setNewTenLabel('');
                            setNewTenIris(8);
                            setNewTenGdoc('');
                            setNewTenRaw('');
                            setNewTenEmails('');
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold"
                        >
                          <X className="w-3 h-3" />
                          Batal Edit
                        </button>
                      )}
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                      <input
                        type="text"
                        value={newTenKey}
                        disabled={Boolean(editingTenantKey)}
                        onChange={(e) => setNewTenKey(e.target.value)}
                        placeholder="Key (mis. unhan)"
                        className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular disabled:opacity-60"
                      />
                      <input
                        type="text"
                        value={newTenLabel}
                        onChange={(e) => setNewTenLabel(e.target.value)}
                        placeholder="Label (mis. UNHAN)"
                        className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)]"
                      />
                      <input
                        type="number"
                        value={newTenIris}
                        onChange={(e) => setNewTenIris(Number(e.target.value) || 1)}
                        placeholder={`IRIS ${tenantWs.toUpperCase()} Customer ID`}
                        className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                      />
                      <input
                        type="text"
                        value={newTenEmails}
                        onChange={(e) => setNewTenEmails(e.target.value)}
                        placeholder="Email penerima (pisah koma, opsional)"
                        className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                      />
                      {tenantWs !== 'soc' && (
                        <>
                          <input
                            type="text"
                            value={newTenGdoc}
                            onChange={(e) => setNewTenGdoc(e.target.value)}
                            placeholder="Folder Laporan Drive (ID atau URL)"
                            className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                          />
                          <input
                            type="text"
                            value={newTenRaw}
                            onChange={(e) => setNewTenRaw(e.target.value)}
                            placeholder="Folder Alert JSON Drive (ID atau URL)"
                            className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                          />
                        </>
                      )}
                      <button
                        type="button"
                        disabled={addTenantMut.isPending}
                        onClick={() => addTenantMut.mutate()}
                        className="h-[38px] inline-flex items-center justify-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        {editingTenantKey ? `Perbarui Tenant ${editingTenantKey}` : `Simpan Tenant ${tenantWs.toUpperCase()}`}
                      </button>
                    </div>
                    {tenantWs !== 'soc' && (
                      <div className="text-[11px] text-[var(--muted)]">
                        Tip: Kolom Folder Drive mendukung ID folder langsung maupun URL penuh{' '}
                        <code className="font-mono-tabular">https://drive.google.com/drive/folders/...</code>.
                      </div>
                    )}
                  </div>
                </div>
              </SectionCard>

              <SectionCard title={`Shared Counter ${tenantWs.toUpperCase()} (Baseline Nomor Tiket & IRIS)`}>
                <div className="space-y-3 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                    <label className="space-y-1">
                      <span className="font-semibold text-[var(--text-2)]">Last IRIS {tenantWs.toUpperCase()} Case ID</span>
                      <input
                        type="text"
                        value={counterCaseID}
                        onChange={(e) => setCounterCaseID(e.target.value)}
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>
                    {activeTenants.map((t) => (
                      <label key={t.key} className="space-y-1">
                        <span className="font-semibold text-[var(--text-2)]">{t.label}</span>
                        <input
                          type="text"
                          value={counterTickets[t.key] || ''}
                          onChange={(e) => setCounterTickets((prev) => ({ ...prev, [t.key]: e.target.value }))}
                          className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                        />
                      </label>
                    ))}
                  </div>
                  <button
                    type="button"
                    disabled={syncCounterMut.isPending}
                    onClick={() => syncCounterMut.mutate()}
                    className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold"
                  >
                    <Save className="w-3.5 h-3.5" />
                    Simpan Counter {tenantWs.toUpperCase()}
                  </button>
                </div>
              </SectionCard>
            </>
          )}

          {/* TAB: SOC FEED (DEDUP) */}
          {tab === 'socfeed' && <SocFeedSettingsSection onToast={onToast} />}

          {/* TAB 3: WAZUH & INDEXER */}
          {tab === 'wazuh' && (
            <SectionCard
              title="Koneksi & Indexer Wazuh (OpenSearch)"
              action={
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={testWazuhMut.isPending}
                    onClick={() => testWazuhMut.mutate()}
                    className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-semibold"
                  >
                    <PlugZap className="w-3.5 h-3.5" />
                    Test Koneksi
                  </button>
                  <button
                    type="button"
                    disabled={saveWazuhMut.isPending}
                    onClick={() => saveWazuhMut.mutate()}
                    className="h-[36px] inline-flex items-center gap-1.5 px-3.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold"
                  >
                    <Save className="w-3.5 h-3.5" />
                    Simpan Wazuh
                  </button>
                </div>
              }
            >
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="font-semibold text-[var(--text-2)]">Wazuh Indexer URL</span>
                    <input
                      type="text"
                      value={wzForm.indexerUrl}
                      onChange={(e) => {
                        setWzForm((p) => ({ ...p, indexerUrl: e.target.value }));
                        setWzTestResult(null);
                      }}
                      placeholder="https://wazuh-indexer.example.com:9200"
                      className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-[var(--text-2)]">Index Pattern Global</span>
                    <input
                      type="text"
                      value={wzForm.indexPattern}
                      onChange={(e) => {
                        setWzForm((p) => ({ ...p, indexPattern: e.target.value }));
                        setWzTestResult(null);
                      }}
                      className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-[var(--text-2)]">Username OpenSearch</span>
                    <input
                      type="text"
                      value={wzForm.username}
                      onChange={(e) => {
                        setWzForm((p) => ({ ...p, username: e.target.value }));
                        setWzTestResult(null);
                      }}
                      className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                    />
                  </label>
                  <div className="space-y-1.5">
                    <label className="block space-y-1">
                      <span className="font-semibold text-[var(--text-2)]">
                        Password OpenSearch {wzForm.hasPassword ? '(Tersimpan Terenkripsi)' : ''}
                      </span>
                      <input
                        type="password"
                        value={wzForm.password || ''}
                        onChange={(e) => {
                          const val = e.target.value;
                          setWzForm((p) => ({ ...p, password: val }));
                          if (val) setClearWzPassword(false);
                          setWzTestResult(null);
                        }}
                        placeholder={wzForm.hasPassword ? 'Kosongkan bila tidak diganti' : 'Password OpenSearch'}
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    </label>
                    {wzForm.hasPassword && !wzForm.password && (
                      <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--muted)]">
                        <input
                          type="checkbox"
                          checked={clearWzPassword}
                          onChange={(e) => {
                            setClearWzPassword(e.target.checked);
                            setWzTestResult(null);
                          }}
                        />
                        <span>Hapus password tersimpan</span>
                      </label>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={wzForm.verifyTls}
                        onChange={(e) => {
                          setWzForm((p) => ({ ...p, verifyTls: e.target.checked }));
                          setWzTestResult(null);
                        }}
                      />
                      <span>Verifikasi Sertifikat TLS (HTTPS Strict)</span>
                    </label>
                    <p className="text-xs text-[var(--muted)] mt-0.5 pl-5">
                      Biarkan nonaktif jika mengakses OpenSearch via load balancer / IP internal yang memakai sertifikat node.
                    </p>
                  </div>

                  {wzTestResult && (
                    <span
                      className={`px-3 py-1.5 rounded-lg border font-mono-tabular text-xs font-semibold ${
                        wzTestResult.ok
                          ? 'bg-[var(--green-bg)] text-[var(--green)] border-[var(--green-line)]'
                          : 'bg-[var(--rose-bg)] text-[var(--rose)] border-[var(--rose-line)]'
                      }`}
                    >
                      {wzTestResult.text}
                    </span>
                  )}
                </div>

                <div className="pt-2 border-t border-[var(--line)] space-y-2.5">
                  <div className="font-bold text-[var(--text-2)]">Pola Indeks per Tenant</div>
                  <div className="divide-y divide-[var(--line)] rounded-xl border border-[var(--line)]">
                    {wzForm.tenantIndexers.map((ti) => (
                      <div key={ti.id} className="px-3 py-2 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <span className="font-semibold text-[var(--text)] mr-2">{ti.name}</span>
                          <span className="font-mono-tabular text-[var(--muted)]">{ti.pattern}</span>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            setWzForm((p) => ({
                              ...p,
                              tenantIndexers: p.tenantIndexers.filter((x) => x.id !== ti.id),
                            }))
                          }
                          className="p-1.5 rounded border border-[var(--rose-line)] text-[var(--rose)]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                    <input
                      type="text"
                      value={newWzId}
                      onChange={(e) => setNewWzId(e.target.value)}
                      placeholder="Tenant ID"
                      className="h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                    />
                    <input
                      type="text"
                      value={newWzName}
                      onChange={(e) => setNewWzName(e.target.value)}
                      placeholder="Nama Tenant"
                      className="h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                    />
                    <input
                      type="text"
                      value={newWzPattern}
                      onChange={(e) => setNewWzPattern(e.target.value)}
                      placeholder="wazuh-alerts-*4.x-tenant-*"
                      className="h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        if (!newWzId.trim() || !newWzName.trim() || !newWzPattern.trim()) return;
                        setWzForm((p) => ({
                          ...p,
                          tenantIndexers: [
                            ...p.tenantIndexers,
                            { id: newWzId.trim().toLowerCase(), name: newWzName.trim(), pattern: newWzPattern.trim() },
                          ],
                        }));
                        setNewWzId('');
                        setNewWzName('');
                      }}
                      className="h-[36px] inline-flex items-center justify-center gap-1 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-semibold"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      Tambah Indeks
                    </button>
                  </div>
                </div>
              </div>
            </SectionCard>
          )}

          {/* TAB 4: INTEGRASI & VAULT (SCREENSHOT 3 PARITY) */}
          {tab === 'vault' && (
            <div className="space-y-4">
              <SectionCard
                title="Integrasi Google Workspace (OAuth2)"
                subtitle="Otorisasi Google Drive (GDoc + Raw Alert) dan Google Sheets (MTTD)"
                action={
                  <StatusPill
                    status={oauthQ.data?.connected ? 'ok' : oauthQ.data?.configured ? 'degraded' : 'unconfigured'}
                    label={oauthQ.data?.connected ? `Terhubung: ${oauthQ.data.accountEmail || 'OK'}` : 'Belum Terhubung'}
                  />
                }
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <input
                    type="text"
                    value={clientId}
                    onChange={(e) => setClientId(e.target.value)}
                    placeholder="Google OAuth Client ID"
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                  />
                  <input
                    type="password"
                    value={clientSecret}
                    onChange={(e) => setClientSecret(e.target.value)}
                    placeholder="Client Secret (disimpan terenkripsi)"
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                  />
                  <input
                    type="text"
                    value={redirectUri}
                    onChange={(e) => setRedirectUri(e.target.value)}
                    placeholder="Redirect URI"
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                  />
                  <div className="md:col-span-3 flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={!clientId || !clientSecret || oauthCfgMut.isPending}
                      onClick={() => oauthCfgMut.mutate()}
                      className="h-[38px] inline-flex items-center gap-1.5 px-3.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold disabled:opacity-50"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Simpan Client OAuth2
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          const r = await getGoogleOAuthAuthURL();
                          window.open(r.url, '_blank', 'noopener,noreferrer');
                        } catch (err) {
                          onToast('error', err instanceof Error ? err.message : 'Gagal membuat auth URL');
                        }
                      }}
                      className="h-[38px] inline-flex items-center gap-1.5 px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] font-semibold"
                    >
                      <Cloud className="w-3.5 h-3.5" />
                      Hubungkan Akun Google
                    </button>
                    {oauthQ.data?.connected && (
                      <button
                        type="button"
                        onClick={async () => {
                          await disconnectGoogleOAuth();
                          void oauthQ.refetch();
                          onToast('info', 'Koneksi Google diputus');
                        }}
                        className="h-[38px] inline-flex items-center gap-1.5 px-3.5 rounded-lg border border-[var(--rose-line)] text-[var(--rose)] font-semibold"
                      >
                        <Unlink className="w-3.5 h-3.5" />
                        Putus Koneksi
                      </button>
                    )}
                  </div>
                </div>
              </SectionCard>

              <SectionCard
                title="Encrypted Secrets (AES-256-GCM)"
                subtitle="Nilai secret tidak pernah dikirim kembali ke browser"
              >
                <div className="space-y-3 text-xs">
                  <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-3">
                    <div className="space-y-2">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-2)]">
                        Utama
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {(
                          [
                            ['iris_api_key', 'IRIS ASOC Key'],
                            ['soc_iris_api_key', 'IRIS SOC Key'],
                            ['poc_iris_api_key', 'IRIS POC Key'],
                            ['smtp_config', 'SMTP ASOC'],
                            ['soc_smtp_config', 'SMTP SOC'],
                            ['telegram_config', 'Telegram'],
                            ['plecoptera_api_key', 'Enrichment Platform Key'],
                          ] as const
                        ).map(([k, lbl]) => {
                          const ok = configuredKeys.has(k);
                          return (
                            <button
                              key={k}
                              type="button"
                              onClick={() => fillSecretTemplate(k)}
                              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium ${
                                ok
                                  ? 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                                  : 'border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                              }`}
                            >
                              <span className={`w-2 h-2 rounded-full ${ok ? 'bg-[var(--green)]' : 'bg-[var(--amber)]'}`} />
                              {lbl} · {ok ? 'Siap' : 'Kosong'}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="pt-2.5 border-t border-[var(--line)] space-y-2">
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--muted)]">
                          Opsional · Direct Fallback
                        </span>
                        <span className="text-[11px] text-[var(--muted)]">
                          Hanya dipakai jika Primary &amp; Fallback Platform tidak tersedia
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {(
                          [
                            ['abuseipdb_api_key', 'AbuseIPDB Key'],
                            ['virustotal_api_key', 'VirusTotal Key'],
                          ] as const
                        ).map(([k, lbl]) => {
                          const ok = configuredKeys.has(k);
                          return (
                            <button
                              key={k}
                              type="button"
                              onClick={() => fillSecretTemplate(k)}
                              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium ${
                                ok
                                  ? 'border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text)]'
                                  : 'border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] hover:bg-[var(--surface-hover)]'
                              }`}
                            >
                              <span className={`w-2 h-2 rounded-full ${ok ? 'bg-[var(--green)]' : 'bg-[var(--amber)]'}`} />
                              {lbl} · {ok ? 'Tersimpan' : 'Kosong'}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  </div>

                  {(secretsQ.data?.items ?? []).length > 0 && (
                    <div className="divide-y divide-[var(--line)] rounded-lg border border-[var(--line)] max-h-44 overflow-y-auto">
                      {secretsQ.data!.items.map((s) => (
                        <div key={s.key} className="p-2.5 flex items-center justify-between gap-2">
                          <div>
                            <div className="font-mono-tabular font-semibold flex items-center gap-1.5">
                              <KeyRound className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" />
                              {s.key}
                            </div>
                            <div className="text-xs text-[var(--muted)]">{s.description || 'Terenkripsi'}</div>
                          </div>
                          <button
                            type="button"
                            onClick={async () => {
                              await deleteStudioSecret(s.key);
                              void secretsQ.refetch();
                              void qc.invalidateQueries({ queryKey: ['health-matrix'] });
                              onToast('info', `Secret "${s.key}" dihapus`);
                            }}
                            className="p-1.5 rounded border border-[var(--rose-line)] text-[var(--rose)]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="space-y-2">
                    <input
                      type="text"
                      value={secKey}
                      onChange={(e) => setSecKey(e.target.value)}
                      placeholder="Key (iris_api_key, soc_iris_api_key, poc_iris_api_key, smtp_config, soc_smtp_config, telegram_config)"
                      className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                    />
                    {secKey.trim() === 'smtp_config' ||
                    secKey.trim() === 'soc_smtp_config' ||
                    secKey.trim() === 'telegram_config' ||
                    secVal.trim().startsWith('{') ? (
                      <textarea
                        rows={5}
                        value={secVal}
                        onChange={(e) => setSecVal(e.target.value)}
                        placeholder='{"host":"smtp.gmail.com",...}'
                        className="w-full p-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-xs"
                      />
                    ) : (
                      <input
                        type="password"
                        value={secVal}
                        onChange={(e) => setSecVal(e.target.value)}
                        placeholder="Plaintext / secret token..."
                        className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                      />
                    )}
                    <input
                      type="text"
                      value={secDesc}
                      onChange={(e) => setSecDesc(e.target.value)}
                      placeholder="Deskripsi"
                      className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={!secKey.trim() || !secVal || secretMut.isPending}
                    onClick={() => secretMut.mutate()}
                    className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    Enkripsi &amp; Simpan Secret
                  </button>
                </div>
              </SectionCard>
            </div>
          )}

          {/* TAB 5: GPU & PRESET MODEL AI MODULAR */}
          {tab === 'gpu' && (
            <div className="space-y-4">
              <SectionCard title="Registri Node GPU Ollama">
                <div className="space-y-3 text-xs">
                  <div className="divide-y divide-[var(--line)] rounded-xl border border-[var(--line)]">
                    {(studioQ.data?.gpuHosts ?? []).map((g) => (
                      <div key={g.id} className="p-3 flex items-center justify-between gap-2">
                        <div>
                          <div className="font-bold flex items-center gap-1.5">
                            <Cpu className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" />
                            {g.name} ({g.id.toUpperCase()})
                          </div>
                          <div className="font-mono-tabular text-[var(--muted)] mt-0.5">
                            {g.baseUrl} · Slot: {g.concurrencyLimit}
                            {g.fallbackGpuId ? ` · Fallback: ${g.fallbackGpuId.toUpperCase()}` : ''}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            if (window.confirm(`Hapus GPU ${g.name}?`)) delGpuMut.mutate(g.id);
                          }}
                          className="p-1.5 rounded-lg border border-[var(--rose-line)] text-[var(--rose)] hover:bg-[var(--rose-bg)]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>

                  <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-2.5">
                    <div className="font-bold text-[var(--text)]">Tambah / Perbarui Node GPU</div>
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                      <input
                        type="text"
                        value={gpuId}
                        onChange={(e) => setGpuId(e.target.value)}
                        placeholder="ID (misal: h100)"
                        className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                      />
                      <input
                        type="text"
                        value={gpuName}
                        onChange={(e) => setGpuName(e.target.value)}
                        placeholder="Nama Node"
                        className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)]"
                      />
                      <input
                        type="text"
                        value={gpuUrl}
                        onChange={(e) => setGpuUrl(e.target.value)}
                        placeholder="http://host:11434"
                        className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular md:col-span-2"
                      />
                      <input
                        type="number"
                        min={1}
                        max={8}
                        value={gpuSlots}
                        onChange={(e) => setGpuSlots(Number(e.target.value) || 1)}
                        className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                      />
                      <input
                        type="text"
                        value={gpuFallback}
                        onChange={(e) => setGpuFallback(e.target.value)}
                        placeholder="Fallback GPU (opsional)"
                        className="h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] font-mono-tabular"
                      />
                      <label className="inline-flex items-center gap-2 cursor-pointer md:col-span-2">
                        <input
                          type="checkbox"
                          checked={gpuAutoFailover}
                          onChange={(e) => setGpuAutoFailover(e.target.checked)}
                        />
                        <span>Auto-Failover ke GPU cadangan bila Ollama tidak merespons</span>
                      </label>
                    </div>
                    <div>
                      <button
                        type="button"
                        disabled={!gpuId || !gpuName || gpuMut.isPending}
                        onClick={() => gpuMut.mutate()}
                        className="h-[36px] inline-flex items-center gap-1.5 px-3.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold disabled:opacity-50"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        Tambah / Perbarui GPU
                      </button>
                    </div>
                  </div>
                </div>
              </SectionCard>

              <AIPresetManager
                gpuHosts={studioQ.data?.gpuHosts ?? []}
                presets={studioQ.data?.aiPresets ?? []}
                onToast={onToast}
              />
            </div>
          )}

          {/* TAB 6: MANAJEMEN USER */}
          {tab === 'users' && (
            <SectionCard title="Manajemen User" subtitle="Tambah analis atau admin baru, ubah role, atau nonaktifkan akun">
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Username"
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
                  />
                  <input
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Nama Tampilan"
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                  />
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Password awal"
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)]"
                  />
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as 'analyst' | 'admin')}
                    className="h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-semibold"
                  >
                    <option value="analyst">Analyst</option>
                    <option value="admin">Admin</option>
                  </select>
                  <button
                    type="button"
                    disabled={!username.trim() || password.length < 6 || createUserMut.isPending}
                    onClick={() => createUserMut.mutate()}
                    className="h-[38px] inline-flex items-center justify-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] font-semibold disabled:opacity-50"
                  >
                    <UserPlus className="w-3.5 h-3.5" />
                    Tambah User
                  </button>
                </div>

                <div className="overflow-x-auto border border-[var(--line)] rounded-xl">
                  <table className="w-full text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-[var(--line)] bg-[var(--surface-2)] text-left text-[var(--muted)]">
                        <th className="py-3 px-4">Pengguna</th>
                        <th className="py-3 px-3">Username</th>
                        <th className="py-3 px-3">Role</th>
                        <th className="py-3 px-3">Status</th>
                        <th className="py-3 px-4 text-right">Aksi</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--line)]">
                      {(usersQ.data?.items ?? []).map((u) => (
                        <tr key={u.id} className="hover:bg-[var(--surface-hover)]">
                          <td className="py-2.5 px-4">
                            <div className="flex items-center gap-2.5">
                              <UserAvatar displayName={u.displayName} avatarUrl={avatarUrlForUser(u)} size="sm" />
                              <span className="font-semibold text-[var(--text)]">{u.displayName}</span>
                            </div>
                          </td>
                          <td className="py-2.5 px-3 font-mono-tabular text-[var(--text-2)]">{u.username}</td>
                          <td className="py-2.5 px-3">
                            {u.id === currentUserId ? (
                              <span className="font-mono-tabular uppercase font-semibold">{u.role}</span>
                            ) : (
                              <select
                                value={u.role}
                                onChange={(e) => updateUserMut.mutate({ id: u.id, patch: { role: e.target.value } })}
                                className="px-2 py-1 rounded border border-[var(--line)] bg-[var(--surface-2)] font-mono-tabular uppercase"
                              >
                                <option value="analyst">ANALYST</option>
                                <option value="admin">ADMIN</option>
                              </select>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            <StatusPill status={u.isActive ? 'ok' : 'rejected'} label={u.isActive ? 'Aktif' : 'Nonaktif'} />
                          </td>
                          <td className="py-2.5 px-4 text-right space-x-1.5">
                            {u.id !== currentUserId && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => updateUserMut.mutate({ id: u.id, patch: { isActive: !u.isActive } })}
                                  className="px-2.5 py-1 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] font-semibold"
                                >
                                  {u.isActive ? 'Nonaktifkan' : 'Aktifkan'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (window.confirm(`Hapus akun ${u.username}?`)) delUserMut.mutate(u.id);
                                  }}
                                  className="p-1.5 rounded-lg border border-[var(--rose-line)] text-[var(--rose)] inline-flex items-center"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </SectionCard>
          )}
        </div>
      </div>
    </div>
  );
}
