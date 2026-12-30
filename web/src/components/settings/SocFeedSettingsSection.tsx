import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle2,
  PlugZap,
  Plus,
  RefreshCw,
  Save,
  Square,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  getSocFeedConfig,
  saveSocFeedConfig,
  stopSocFeedSync,
  syncSocFeed,
  testSocFeed,
  type SocFeedConfig,
  type SocFeedExportSummary,
  type SocFeedTenantMapping,
} from '../../lib/api';
import { useI18n } from '../../lib/i18n';
import { SectionCard, StatusPill } from '../ui/Primitives';

interface SocFeedSettingsSectionProps {
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}

const DEFAULT_CONFIG: SocFeedConfig = {
  enabled: false,
  baseUrl: '',
  apiKey: '',
  hasApiKey: false,
  verifyTls: true,
  timeoutSeconds: 30,
  syncIntervalSeconds: 15,
  initialLookbackHours: 24,
  defaultSampleLimit: 50,
  defaultGpuProfile: 'a30',
  tenantMappings: [],
};

function formatSyncTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('id-ID', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function SocFeedSettingsSection({ onToast }: SocFeedSettingsSectionProps) {
  const { tx } = useI18n();
  const qc = useQueryClient();
  const cfgQ = useQuery({ queryKey: ['soc-feed-config'], queryFn: getSocFeedConfig });

  const [form, setForm] = useState<SocFeedConfig>(DEFAULT_CONFIG);
  const [clearApiKey, setClearApiKey] = useState(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    summary?: SocFeedExportSummary;
    error?: string;
  } | null>(null);

  const [newSourceTenant, setNewSourceTenant] = useState('');
  const [newMecoTenant, setNewMecoTenant] = useState('');
  const [newWorkspace, setNewWorkspace] = useState<'asoc' | 'soc' | 'poc'>('asoc');

  useEffect(() => {
    if (cfgQ.data?.config) {
      setForm({
        ...DEFAULT_CONFIG,
        ...cfgQ.data.config,
        apiKey: '',
        tenantMappings: cfgQ.data.config.tenantMappings ?? [],
      });
      setClearApiKey(false);
    }
  }, [cfgQ.data]);

  const saveMut = useMutation({
    mutationFn: () =>
      saveSocFeedConfig({
        ...form,
        baseUrl: form.baseUrl.trim(),
        apiKey: form.apiKey?.trim() || '',
        clearApiKey,
      }),
    onSuccess: (res) => {
      setForm((prev) => ({ ...prev, ...res.config, apiKey: '' }));
      setClearApiKey(false);
      void qc.invalidateQueries({ queryKey: ['soc-feed-config'] });
      void qc.invalidateQueries({ queryKey: ['soc-feed'] });
      onToast('success', tx('Konfigurasi SOC Feed disimpan & syncer diperbarui', 'SOC Feed configuration saved & syncer woken'));
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : tx('Gagal menyimpan SOC Feed', 'Failed to save SOC Feed'));
    },
  });

  const testMut = useMutation({
    mutationFn: () =>
      testSocFeed({
        baseUrl: form.baseUrl.trim(),
        apiKey: form.apiKey?.trim() || undefined,
        clearApiKey,
        verifyTls: form.verifyTls,
        timeoutSeconds: form.timeoutSeconds,
      }),
    onSuccess: (res) => {
      setTestResult({ ok: true, summary: res.summary });
      onToast(
        'success',
        tx(
          `Koneksi Export API OK (${res.summary?.dedup_closed ?? 0} dedup closed)`,
          `Export API connection OK (${res.summary?.dedup_closed ?? 0} dedup closed)`,
        ),
      );
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : tx('Koneksi Export API gagal', 'Export API connection failed');
      setTestResult({ ok: false, error: msg });
      onToast('error', msg);
    },
  });

  const syncMut = useMutation({
    mutationFn: () => syncSocFeed(),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['soc-feed-config'] });
      void qc.invalidateQueries({ queryKey: ['soc-feed'] });
      onToast(
        res.sync.stopped ? 'info' : 'success',
        res.sync.stopped
          ? tx('Sync SOC Feed dihentikan', 'SOC Feed sync stopped')
          : res.sync.hasMore
            ? tx(
                `+${res.sync.lastDedupSynced} cluster ditarik — sisa data dilanjutkan di background`,
                `+${res.sync.lastDedupSynced} clusters pulled — remaining data continuing in background`,
              )
            : tx(
                `Sync selesai (${res.sync.lastDedupSynced} cluster)`,
                `Sync finished (${res.sync.lastDedupSynced} clusters)`,
              ),
      );
    },
    onError: (err) => {
      void qc.invalidateQueries({ queryKey: ['soc-feed-config'] });
      onToast('error', err instanceof Error ? err.message : tx('Sync SOC Feed gagal', 'SOC Feed sync failed'));
    },
  });

  const stopSyncMut = useMutation({
    mutationFn: stopSocFeedSync,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['soc-feed-config'] });
      void qc.invalidateQueries({ queryKey: ['soc-feed'] });
      onToast('info', tx('Sync SOC Feed dihentikan', 'SOC Feed sync stopped'));
    },
    onError: (err) => {
      onToast('error', err instanceof Error ? err.message : tx('Gagal menghentikan sync', 'Failed to stop sync'));
    },
  });

  const addMapping = () => {
    const src = newSourceTenant.trim();
    const dst = newMecoTenant.trim();
    if (!src || !dst) {
      onToast('error', tx('Source Tenant ID dan Tenant Mecoptera wajib diisi', 'Source Tenant ID and Mecoptera Tenant are required'));
      return;
    }
    const next: SocFeedTenantMapping[] = [
      ...form.tenantMappings.filter(
        (m) => !(m.sourceTenantId.toLowerCase() === src.toLowerCase() && m.workspace === newWorkspace),
      ),
      { sourceTenantId: src, mecopteraTenant: dst, workspace: newWorkspace },
    ];
    setForm((prev) => ({ ...prev, tenantMappings: next }));
    setNewSourceTenant('');
    setNewMecoTenant('');
  };

  const removeMapping = (idx: number) => {
    setForm((prev) => ({
      ...prev,
      tenantMappings: prev.tenantMappings.filter((_, i) => i !== idx),
    }));
  };

  const syncStatus = cfgQ.data?.sync;
  const canStopSync = Boolean(
    syncStatus?.configured &&
      (syncMut.isPending || syncStatus.syncing || syncStatus.hasMore || (syncStatus.enabled && !syncStatus.stopped)),
  );
  const statusPillKey = !syncStatus?.configured
    ? 'unconfigured'
    : syncStatus.syncing || syncStatus.hasMore
      ? 'running'
      : syncStatus.stopped
        ? 'skipped'
        : syncStatus.lastError
          ? 'degraded'
          : syncStatus.enabled
            ? 'healthy'
            : 'skipped';
  const statusPillLabel = !syncStatus?.configured
    ? tx('Belum Dikonfigurasi', 'Unconfigured')
    : syncStatus.syncing
      ? tx('Menyinkronkan...', 'Syncing...')
      : syncStatus.stopped
        ? tx('Dihentikan', 'Stopped')
        : syncStatus.hasMore
          ? tx('Menarik data...', 'Catching up...')
          : syncStatus.lastError
            ? tx('Error Sync', 'Sync Error')
            : syncStatus.enabled
              ? tx('Aktif', 'Active')
              : tx('Nonaktif', 'Disabled');

  return (
    <SectionCard
      title={tx('SOC Feed — Upstream Export API v2.1', 'SOC Feed — Upstream Export API v2.1')}
      subtitle={tx(
        'Tarik klaster dedup & detail alert (DEDUP-01 & DEDUP-02) 1 arah read-only tanpa hardcode URL/key. Secret disimpan terenkripsi di AES-256-GCM Vault.',
        'Pull dedup clusters & alert details (DEDUP-01 & DEDUP-02) 1-way read-only with zero hardcoded URL/key. Secret is encrypted in the AES-256-GCM Vault.',
      )}
      action={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={testMut.isPending}
            onClick={() => testMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs font-semibold hover:bg-[var(--surface-hover)] disabled:opacity-60"
          >
            <PlugZap className="w-3.5 h-3.5" />
            {testMut.isPending ? tx('Menguji...', 'Testing...') : tx('Test Koneksi', 'Test Connection')}
          </button>
          <button
            type="button"
            disabled={syncMut.isPending || !syncStatus?.configured}
            onClick={() => syncMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncMut.isPending ? 'animate-spin' : ''}`} />
            {tx('Sync Sekarang', 'Sync Now')}
          </button>
          <button
            type="button"
            disabled={stopSyncMut.isPending || !canStopSync}
            onClick={() => stopSyncMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-xs font-semibold hover:opacity-90 disabled:opacity-45"
          >
            <Square className="w-3 h-3 fill-current" />
            {tx('Stop Sync', 'Stop Sync')}
          </button>
          <button
            type="button"
            disabled={saveMut.isPending}
            onClick={() => saveMut.mutate()}
            className="h-[36px] inline-flex items-center gap-1.5 px-3.5 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold hover:opacity-95 disabled:opacity-60"
          >
            <Save className="w-3.5 h-3.5" />
            {saveMut.isPending ? tx('Menyimpan...', 'Saving...') : tx('Simpan SOC Feed', 'Save SOC Feed')}
          </button>
        </div>
      }
    >
      <div className="space-y-5 text-xs">
        {/* Status strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <StatusPill status={statusPillKey} label={statusPillLabel} />
            <span className="text-[var(--muted)] font-mono-tabular">
              {tx('Sync sukses terakhir', 'Last success')}: {formatSyncTime(syncStatus?.lastSuccessAt)}
              {syncStatus?.cursorSince ? ` · cursor ${formatSyncTime(syncStatus.cursorSince)}` : ''}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[var(--muted)] font-mono-tabular">
            <span>Schema: v{syncStatus?.summary?.schema_version || '2.1'}</span>
            <span>Dedup Closed: {(syncStatus?.summary?.dedup_closed ?? 0).toLocaleString('id-ID')}</span>
          </div>
        </div>

        {syncStatus?.lastError && (
          <div className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] px-3 py-2 text-[var(--rose)] font-mono-tabular break-words">
            {syncStatus.lastError}
          </div>
        )}

        {testResult && (
          <div
            className={`rounded-lg border px-3 py-2 flex items-start gap-2 ${
              testResult.ok
                ? 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                : 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
            }`}
          >
            {testResult.ok ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <div className="font-mono-tabular">
              {testResult.ok
                ? tx(
                    `Terhubung ke Export API v${testResult.summary?.schema_version || '2.1'} — dedup_closed=${(testResult.summary?.dedup_closed ?? 0).toLocaleString('id-ID')}`,
                    `Connected to Export API v${testResult.summary?.schema_version || '2.1'} — dedup_closed=${(testResult.summary?.dedup_closed ?? 0).toLocaleString('en-US')}`,
                  )
                : testResult.error}
            </div>
          </div>
        )}

        {/* Enable toggle */}
        <label className="flex items-center justify-between gap-4 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-3 cursor-pointer">
          <div>
            <div className="font-semibold text-[var(--text)]">
              {tx('Aktifkan Background Incremental Sync', 'Enable Background Incremental Sync')}
            </div>
            <div className="text-[var(--muted)] mt-0.5">
              {tx(
                'Menarik klaster CLOSED (DEDUP-01) menggunakan keyset pagination ke cache lokal PostgreSQL agar UI Bento cepat & hemat rate-limit.',
                'Polls CLOSED clusters (DEDUP-01) via keyset pagination into local PostgreSQL cache for fast Bento UI & low upstream load.',
              )}
            </div>
          </div>
          <input
            type="checkbox"
            checked={form.enabled}
            onChange={(e) => setForm((p) => ({ ...p, enabled: e.target.checked }))}
            className="w-4 h-4 accent-[var(--ws-accent)] shrink-0"
          />
        </label>

        {/* Connection fields */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1 sm:col-span-2">
            <span className="font-semibold text-[var(--text-2)]">
              {tx('Base URL Export API Dashboard', 'Dashboard Export API Base URL')}
            </span>
            <input
              type="text"
              value={form.baseUrl}
              onChange={(e) => {
                setForm((p) => ({ ...p, baseUrl: e.target.value }));
                setTestResult(null);
              }}
              placeholder="http://<wazuh-asoc-host>/api/v1/export"
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
            />
          </label>

          <div className="space-y-1.5 sm:col-span-2">
            <label className="block space-y-1">
              <span className="font-semibold text-[var(--text-2)]">
                Export API Key (`X-API-Key`){' '}
                {form.hasApiKey ? tx('(Tersimpan Terenkripsi)', '(Stored Encrypted)') : ''}
              </span>
              <input
                type="password"
                value={form.apiKey || ''}
                onChange={(e) => {
                  const val = e.target.value;
                  setForm((p) => ({ ...p, apiKey: val }));
                  if (val) setClearApiKey(false);
                  setTestResult(null);
                }}
                placeholder={
                  form.hasApiKey
                    ? tx('Kosongkan bila tidak diganti', 'Leave blank to keep existing key')
                    : tx('Masukkan EXPORT_API_KEY', 'Enter EXPORT_API_KEY')
                }
                className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
              />
            </label>
            {form.hasApiKey && !form.apiKey && (
              <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--muted)]">
                <input
                  type="checkbox"
                  checked={clearApiKey}
                  onChange={(e) => setClearApiKey(e.target.checked)}
                />
                <span>{tx('Hapus API Key tersimpan saat menyimpan', 'Remove stored API Key on save')}</span>
              </label>
            )}
          </div>

          <label className="space-y-1">
            <span className="font-semibold text-[var(--text-2)]">{tx('Timeout Request (detik)', 'Request Timeout (sec)')}</span>
            <input
              type="number"
              min={5}
              max={120}
              value={form.timeoutSeconds}
              onChange={(e) => setForm((p) => ({ ...p, timeoutSeconds: Number(e.target.value) || 30 }))}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold text-[var(--text-2)]">{tx('Interval Sync (detik)', 'Sync Interval (sec)')}</span>
            <input
              type="number"
              min={5}
              max={3600}
              value={form.syncIntervalSeconds}
              onChange={(e) => setForm((p) => ({ ...p, syncIntervalSeconds: Number(e.target.value) || 15 }))}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold text-[var(--text-2)]">
              {tx('Initial Sync Lookback (jam, 1–720)', 'Initial Sync Lookback (hours, 1–720)')}
            </span>
            <input
              type="number"
              min={1}
              max={720}
              value={form.initialLookbackHours}
              onChange={(e) => setForm((p) => ({ ...p, initialLookbackHours: Number(e.target.value) || 24 }))}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold text-[var(--text-2)]">{tx('Default Sample Limit Raw (1–200)', 'Default Raw Sample Limit (1–200)')}</span>
            <input
              type="number"
              min={1}
              max={200}
              value={form.defaultSampleLimit}
              onChange={(e) => setForm((p) => ({ ...p, defaultSampleLimit: Number(e.target.value) || 50 }))}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
            />
          </label>
          <label className="space-y-1 sm:col-span-2">
            <span className="font-semibold text-[var(--text-2)]">{tx('Default GPU Profile Promote', 'Default Promote GPU Profile')}</span>
            <input
              type="text"
              value={form.defaultGpuProfile}
              onChange={(e) => setForm((p) => ({ ...p, defaultGpuProfile: e.target.value }))}
              placeholder="a30"
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
            />
          </label>
        </div>

        <div className="flex flex-wrap gap-5 pt-1">
          <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--text-2)]">
            <input
              type="checkbox"
              checked={form.verifyTls}
              onChange={(e) => setForm((p) => ({ ...p, verifyTls: e.target.checked }))}
              className="accent-[var(--ws-accent)]"
            />
            <span>{tx('Verifikasi sertifikat TLS (HTTPS)', 'Verify TLS certificate (HTTPS)')}</span>
          </label>
        </div>

        {/* Tenant mappings */}
        <div className="border-t border-[var(--line)] pt-4 space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-[var(--text)]">
              {tx('Mapping Tenant & Workspace (ASOC / SOC / POC)', 'Tenant & Workspace Mapping (ASOC / SOC / POC)')}
            </h3>
            <p className="text-[var(--muted)] mt-0.5">
              {tx(
                'Bila workspace memiliki mapping, tampilan Bento otomatis ter-scope ke tenant tersebut dan memakai nama tenant Mecoptera saat dipromosikan.',
                'When a workspace has mappings, Bento views automatically scope to those tenants and map to the Mecoptera tenant name on promote.',
              )}
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-end">
            <label className="sm:col-span-4 space-y-1">
              <span className="text-[var(--text-2)] font-medium">Source Tenant ID (Dashboard)</span>
              <input
                type="text"
                value={newSourceTenant}
                onChange={(e) => setNewSourceTenant(e.target.value)}
                placeholder="DEFAULT"
                className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
              />
            </label>
            <label className="sm:col-span-4 space-y-1">
              <span className="text-[var(--text-2)] font-medium">Tenant Mecoptera</span>
              <input
                type="text"
                value={newMecoTenant}
                onChange={(e) => setNewMecoTenant(e.target.value)}
                placeholder="TENANT-DEMO"
                className="w-full h-[36px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular"
              />
            </label>
            <label className="sm:col-span-2 space-y-1">
              <span className="text-[var(--text-2)] font-medium">Workspace</span>
              <select
                value={newWorkspace}
                onChange={(e) => setNewWorkspace(e.target.value as 'asoc' | 'soc' | 'poc')}
                className="w-full h-[36px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-semibold uppercase"
              >
                <option value="asoc">ASOC</option>
                <option value="soc">SOC</option>
                <option value="poc">POC</option>
              </select>
            </label>
            <button
              type="button"
              onClick={addMapping}
              className="sm:col-span-2 h-[36px] inline-flex items-center justify-center gap-1 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold hover:opacity-90"
            >
              <Plus className="w-3.5 h-3.5" />
              {tx('Tambah', 'Add')}
            </button>
          </div>

          {form.tenantMappings.length === 0 ? (
            <div className="rounded-lg border border-dashed border-[var(--line-strong)] px-3 py-3 text-center text-[var(--muted)]">
              {tx(
                'Belum ada mapping tenant — semua tenant dari upstream akan tampil di setiap workspace.',
                'No tenant mappings yet — all upstream tenants will appear across every workspace.',
              )}
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-[var(--line)]">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[var(--surface-2)] border-b border-[var(--line)] text-[var(--muted)] uppercase tracking-wider text-[10px]">
                    <th className="py-2 px-3">Source Tenant ID</th>
                    <th className="py-2 px-3">Tenant Mecoptera</th>
                    <th className="py-2 px-3">Workspace</th>
                    <th className="py-2 px-3 text-right">{tx('Aksi', 'Action')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--line)]">
                  {form.tenantMappings.map((m, idx) => (
                    <tr key={`${m.workspace}-${m.sourceTenantId}-${idx}`} className="hover:bg-[var(--surface-hover)]">
                      <td className="py-2 px-3 font-mono-tabular text-[var(--text)]">{m.sourceTenantId}</td>
                      <td className="py-2 px-3 font-mono-tabular text-[var(--text)]">{m.mecopteraTenant}</td>
                      <td className="py-2 px-3">
                        <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-bold uppercase bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]">
                          {m.workspace}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-right">
                        <button
                          type="button"
                          onClick={() => removeMapping(idx)}
                          aria-label={tx('Hapus mapping', 'Delete mapping')}
                          className="p-1 rounded hover:bg-[var(--rose-bg)] text-[var(--rose)]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </SectionCard>
  );
}
