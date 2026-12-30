import { AlertCircle, ChevronDown, ChevronRight, FilterX, Plus, Save, Trash2, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { SocFeedExcludeRule } from '../../lib/api';
import { useI18n } from '../../lib/i18n';
import { NativeDialog } from '../ui/Primitives';

export interface DedupExcludeModalProps {
  open: boolean;
  workspace: string;
  tenants: string[];
  rules: SocFeedExcludeRule[];
  saving: boolean;
  errorText: string | null;
  onSave: (nextRules: SocFeedExcludeRule[]) => void;
  onClose: () => void;
}

const SYNTAX_EXAMPLES = [
  'rule.id: 31101 AND rule.level < 7',
  'agent.name: *staging* OR data.srcip: 10.20.*',
  'rule.description: "PAM: Login session opened."',
  'NOT (priority: P0 OR event_count >= 500)',
  'rule.id: (5501 OR 5502) AND category: "Privilege Escalation"',
];

export function DedupExcludeModal({
  open,
  workspace,
  tenants,
  rules,
  saving,
  errorText,
  onSave,
  onClose,
}: DedupExcludeModalProps) {
  const { tx } = useI18n();
  const [draft, setDraft] = useState<SocFeedExcludeRule[]>([]);
  const [selectedTenant, setSelectedTenant] = useState('*');
  const [customTenant, setCustomTenant] = useState('');
  const [showHelp, setShowHelp] = useState(false);

  useEffect(() => {
    if (!open) return;
    setDraft(rules.map((r) => ({ ...r })));
  }, [open, rules]);

  const tenantList = useMemo(() => {
    const set = new Set<string>(['*']);
    for (const t of tenants) {
      if (t.trim()) set.add(t.trim());
    }
    for (const r of draft) {
      if (r.tenantId && r.tenantId.trim()) set.add(r.tenantId.trim());
    }
    const others = Array.from(set)
      .filter((t) => t !== '*')
      .sort((a, b) => a.localeCompare(b));
    return ['*', ...others];
  }, [tenants, draft]);

  const activeCountByTenant = useMemo(() => {
    const map: Record<string, number> = {};
    for (const r of draft) {
      if (!r.enabled) continue;
      const key = r.tenantId || '*';
      map[key] = (map[key] ?? 0) + 1;
    }
    return map;
  }, [draft]);

  const totalCountByTenant = useMemo(() => {
    const map: Record<string, number> = {};
    for (const r of draft) {
      const key = r.tenantId || '*';
      map[key] = (map[key] ?? 0) + 1;
    }
    return map;
  }, [draft]);

  const tenantRules = useMemo(
    () => draft.filter((r) => (r.tenantId || '*').toLowerCase() === selectedTenant.toLowerCase()),
    [draft, selectedTenant],
  );

  const handleAddRule = () => {
    const id = `excl-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    setDraft((prev) => [
      ...prev,
      {
        id,
        workspace,
        tenantId: selectedTenant,
        name: '',
        dql: '',
        enabled: true,
      },
    ]);
  };

  const handleAddCustomTenant = () => {
    const val = customTenant.trim();
    if (!val) return;
    setSelectedTenant(val);
    setCustomTenant('');
  };

  const updateRule = (id: string, patch: Partial<SocFeedExcludeRule>) => {
    setDraft((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const removeRule = (id: string) => {
    setDraft((prev) => prev.filter((r) => r.id !== id));
  };

  const handleSave = () => {
    onSave(draft);
  };

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      ariaLabel={tx('Kelola Exclude DQL per Tenant', 'Manage Per-Tenant DQL Exclude Rules')}
      panelClassName="glass-card w-[min(96vw,880px)] h-[min(86dvh,640px)] rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden flex flex-col text-[var(--text)]"
    >
      {/* Header */}
      <div className="shrink-0 px-5 py-3.5 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <FilterX className="w-4 h-4 text-[var(--ws-accent-text)] shrink-0" aria-hidden="true" />
          <div className="min-w-0">
            <h2 className="text-sm font-bold text-[var(--text)] truncate">
              {tx('Exclude DQL Modular per Tenant', 'Modular Per-Tenant DQL Excludes')}
            </h2>
            <p className="text-[11px] text-[var(--muted)] truncate">
              {tx(
                `Cluster yang cocok dengan query DQL aktif disembunyikan di workspace ${workspace.toUpperCase()}.`,
                `Clusters matching active DQL queries are hidden in workspace ${workspace.toUpperCase()}.`,
              )}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label={tx('Tutup', 'Close')}
          className="p-1.5 rounded-lg text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Body */}
      <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-12 overflow-hidden">
        {/* Left Tenant Rail */}
        <div className="md:col-span-4 border-b md:border-b-0 md:border-r border-[var(--line)] bg-[var(--surface-2)]/60 flex flex-col min-h-0">
          <div className="p-3 border-b border-[var(--line)] space-y-2 shrink-0">
            <div className="text-[10.5px] font-semibold uppercase tracking-wider text-[var(--muted)]">
              {tx('Pilih Tenant', 'Select Tenant')}
            </div>
            <div className="flex gap-1.5">
              <input
                type="text"
                value={customTenant}
                onChange={(e) => setCustomTenant(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    handleAddCustomTenant();
                  }
                }}
                placeholder={tx('Tenant baru...', 'Add tenant ID...')}
                className="flex-1 min-w-0 h-[30px] px-2 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs text-[var(--text)]"
              />
              <button
                type="button"
                onClick={handleAddCustomTenant}
                className="h-[30px] px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text)]"
              >
                +
              </button>
            </div>
          </div>

          <div className="flex-1 min-h-0 overflow-y-auto p-2 space-y-1">
            {tenantList.map((t) => {
              const active = t.toLowerCase() === selectedTenant.toLowerCase();
              const enabledCnt = activeCountByTenant[t] ?? 0;
              const totalCnt = totalCountByTenant[t] ?? 0;
              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => setSelectedTenant(t)}
                  className={`w-full px-2.5 py-2 rounded-lg flex items-center justify-between gap-2 text-xs transition-colors border ${
                    active
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)] font-semibold'
                      : 'border-transparent text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <span className="truncate font-mono-tabular">
                    {t === '*' ? tx('Semua Tenant (*)', 'All Tenants (*)') : t}
                  </span>
                  {totalCnt > 0 && (
                    <span
                      className={`shrink-0 px-1.5 py-0.5 rounded-full font-mono-tabular text-[10px] font-semibold ${
                        enabledCnt > 0
                          ? 'bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]'
                          : 'bg-[var(--control)] text-[var(--muted)]'
                      }`}
                    >
                      {enabledCnt}/{totalCnt}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Right Rules Editor */}
        <div className="md:col-span-8 flex flex-col min-h-0 p-4 gap-3 overflow-y-auto">
          <div className="flex flex-wrap items-center justify-between gap-2 shrink-0">
            <div className="min-w-0">
              <div className="text-xs font-bold text-[var(--text)]">
                {selectedTenant === '*'
                  ? tx(`Rule Global (${workspace.toUpperCase()})`, `Global Rules (${workspace.toUpperCase()})`)
                  : tx(`Rule untuk tenant: ${selectedTenant}`, `Rules for tenant: ${selectedTenant}`)}
              </div>
              <div className="text-[11px] text-[var(--muted)]">
                {tx(
                  'Mendukung AND, OR, NOT, kurung, wildcard *, kutip frasa, dan rule.level < N.',
                  'Supports AND, OR, NOT, parentheses, wildcard *, quoted phrases, and rule.level < N.',
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={handleAddRule}
              className="h-[32px] px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-xs font-semibold inline-flex items-center gap-1.5 hover:opacity-90 shrink-0"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              {tx('Tambah Rule DQL', 'Add DQL Rule')}
            </button>
          </div>

          {errorText && (
            <div className="shrink-0 rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] px-3 py-2 flex items-start gap-2 text-xs text-[var(--rose)]">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span className="break-words">{errorText}</span>
            </div>
          )}

          {/* Rules List */}
          <div className="space-y-2.5 flex-1">
            {tenantRules.length === 0 ? (
              <div className="rounded-xl border border-dashed border-[var(--line-strong)] bg-[var(--surface-2)]/50 p-8 text-center space-y-1.5">
                <div className="text-xs font-semibold text-[var(--text)]">
                  {tx('Belum ada rule exclude untuk tenant ini', 'No exclude rules for this tenant yet')}
                </div>
                <p className="text-[11px] text-[var(--muted)]">
                  {tx(
                    'Klik "Tambah Rule DQL" untuk mulai memfilter noise spesifik tenant ini.',
                    'Click "Add DQL Rule" to filter noise specific to this tenant.',
                  )}
                </p>
              </div>
            ) : (
              tenantRules.map((rule, idx) => (
                <div
                  key={rule.id}
                  className={`rounded-xl border p-3 space-y-2 transition-opacity ${
                    rule.enabled
                      ? 'border-[var(--line-strong)] bg-[var(--surface)]'
                      : 'border-[var(--line)] bg-[var(--surface-2)]/60 opacity-70'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <label className="inline-flex items-center gap-1.5 cursor-pointer shrink-0">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        onChange={(e) => updateRule(rule.id, { enabled: e.target.checked })}
                        className="rounded border-[var(--line-strong)]"
                      />
                      <span className="text-[11px] font-semibold text-[var(--text-2)]">
                        {rule.enabled ? tx('Aktif', 'On') : tx('Mati', 'Off')}
                      </span>
                    </label>
                    <input
                      type="text"
                      value={rule.name}
                      onChange={(e) => updateRule(rule.id, { name: e.target.value })}
                      placeholder={tx(`Nama rule #${idx + 1} (opsional)`, `Rule #${idx + 1} label (optional)`)}
                      className="flex-1 min-w-0 h-[30px] px-2.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
                    />
                    <button
                      type="button"
                      onClick={() => removeRule(rule.id)}
                      aria-label={tx('Hapus rule', 'Delete rule')}
                      className="h-[30px] w-[30px] rounded-lg border border-[var(--line)] text-[var(--muted)] hover:text-[var(--rose)] hover:bg-[var(--rose-bg)] hover:border-[var(--rose-line)] inline-flex items-center justify-center shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>

                  <textarea
                    rows={2}
                    value={rule.dql}
                    onChange={(e) => updateRule(rule.id, { dql: e.target.value })}
                    placeholder='rule.id: 31101 AND rule.level < 7'
                    className="w-full px-2.5 py-2 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] font-mono-tabular text-[11.5px] text-[var(--text)] resize-y min-h-[54px]"
                  />
                </div>
              ))
            )}
          </div>

          {/* Collapsible DQL Quick Reference */}
          <div className="shrink-0 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] overflow-hidden">
            <button
              type="button"
              onClick={() => setShowHelp((v) => !v)}
              className="w-full px-3 py-2 flex items-center justify-between text-[11px] font-semibold text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
            >
              <span>{tx('Contoh Sintaks & Field DQL', 'DQL Syntax & Field Reference')}</span>
              {showHelp ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </button>
            {showHelp && (
              <div className="px-3 pb-3 pt-1 border-t border-[var(--line)] space-y-2 text-[11px]">
                <div className="text-[var(--muted)]">
                  Field:{' '}
                  <code className="font-mono-tabular text-[var(--text-2)]">
                    rule.id, rule.level, rule.description, agent.name, data.srcip, actor, target, category, subcategory, activity, status, priority, event_count, tenant
                  </code>
                </div>
                <div className="space-y-1">
                  {SYNTAX_EXAMPLES.map((ex) => (
                    <div
                      key={ex}
                      className="font-mono-tabular text-[10.5px] px-2 py-1 rounded bg-[var(--surface)] border border-[var(--line)] text-[var(--ws-accent-text)]"
                    >
                      {ex}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="shrink-0 px-5 py-3 border-t border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between gap-2">
        <span className="text-[11px] text-[var(--muted)]">
          {tx(
            `${draft.filter((r) => r.enabled).length} rule aktif dari ${draft.length} total.`,
            `${draft.filter((r) => r.enabled).length} active rules out of ${draft.length} total.`,
          )}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onClose}
            className="h-[34px] px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold text-[var(--text-2)] hover:bg-[var(--surface-hover)]"
          >
            {tx('Batal', 'Cancel')}
          </button>
          <button
            type="button"
            disabled={saving}
            onClick={handleSave}
            className="h-[34px] px-4 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-60"
          >
            <Save className="w-3.5 h-3.5" aria-hidden="true" />
            {saving ? tx('Menyimpan...', 'Saving...') : tx('Simpan Rule', 'Save Rules')}
          </button>
        </div>
      </div>
    </NativeDialog>
  );
}
