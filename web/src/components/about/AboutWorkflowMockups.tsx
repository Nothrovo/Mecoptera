import {
  Activity,
  BarChart3,
  BookMarked,
  CheckCircle2,
  Clock,
  Layers,
  Mail,
  Search,
  Send,
  ShieldCheck,
} from 'lucide-react';
import { useI18n } from '../../lib/i18n';

export function AboutWorkflowMockup({ stepIndex, reducedEffects }: { stepIndex: number; reducedEffects: boolean }) {
  const { tx } = useI18n();
  const enterCls = reducedEffects ? '' : 'about-stage-enter';

  return (
    <div
      key={stepIndex}
      className={`relative rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-sm overflow-hidden ${enterCls}`}
      aria-hidden="true"
    >
      {/* Window chrome */}
      <div className="h-8 px-3 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between">
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[var(--rose-line)]" />
          <span className="w-2.5 h-2.5 rounded-full bg-[var(--amber-line)]" />
          <span className="w-2.5 h-2.5 rounded-full bg-[var(--green-line)]" />
        </div>
        <span className="font-mono-tabular text-[11px] text-[var(--muted)]">
          {stepIndex === 0 && '/deduplication'}
          {stepIndex === 1 && '/antrian'}
          {stepIndex === 2 && '/approval'}
          {stepIndex === 3 && '/kirim-email'}
          {stepIndex === 4 && '/riwayat · /cari-actor'}
        </span>
      </div>

      {/* Step 0: Triase Alert (Symmetric 5-band Bento + Compression Strip) */}
      {stepIndex === 0 && (
        <div className="p-4 space-y-3">
          <div className="flex items-center justify-between gap-2 rounded-lg border border-[var(--line)] bg-[var(--topbar-bg)] px-3 py-1.5 text-[11px]">
            <span className="inline-flex items-center gap-1.5 font-mono-tabular font-semibold text-[var(--text)]">
              <Layers className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" />
              {tx('14.820 raw → 47 cluster', '14,820 raw → 47 clusters')}
            </span>
            <span className="font-mono-tabular text-[10px] font-semibold px-2 py-0.5 rounded-full bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)]">
              -99.7% noise
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <div className="rounded-xl border border-[var(--line-strong)] bg-[var(--surface-2)] p-3 space-y-2">
              <div className="flex items-center justify-between gap-1">
                <span className="text-[11px] font-bold text-[var(--text)] truncate">Web Attack</span>
                <span className="font-mono-tabular text-[9.5px] font-semibold px-1.5 py-0.5 rounded-full bg-[var(--rose-bg)] text-[var(--rose)] border border-[var(--rose-line)]">P0</span>
              </div>
              <div className="flex items-baseline justify-between">
                <span className="font-mono-tabular text-lg font-bold text-[var(--orange)]">14</span>
                <span className="font-mono-tabular text-[10px] text-[var(--muted)]">6.4k raw</span>
              </div>
              <div className="h-2 rounded bg-[var(--line)]/70 w-4/5" />
              <div className="pt-1.5 border-t border-[var(--line)] flex items-center justify-between text-[10px]">
                <span className="text-[var(--muted)]">Split-View</span>
                <span className="px-2 py-0.5 rounded bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-semibold">
                  {tx('Buka Blok', 'Open')}
                </span>
              </div>
            </div>
            <div className="rounded-xl border border-[var(--line-strong)] bg-[var(--surface-2)] p-3 space-y-2">
              <div className="flex items-center justify-between gap-1">
                <span className="text-[11px] font-bold text-[var(--text)] truncate">Auth &amp; Cred</span>
                <span className="font-mono-tabular text-[9.5px] font-semibold px-1.5 py-0.5 rounded-full bg-[var(--orange-bg)] text-[var(--orange)] border border-[var(--orange-line)]">P1</span>
              </div>
              <div className="flex items-baseline justify-between">
                <span className="font-mono-tabular text-lg font-bold text-[var(--amber)]">11</span>
                <span className="font-mono-tabular text-[10px] text-[var(--muted)]">4.2k raw</span>
              </div>
              <div className="h-2 rounded bg-[var(--line)]/70 w-3/4" />
              <div className="pt-1.5 border-t border-[var(--line)] flex items-center justify-between text-[10px]">
                <span className="text-[var(--muted)]">Raw JSON</span>
                <span className="px-2 py-0.5 rounded bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] font-semibold">
                  {tx('Buka Blok', 'Open')}
                </span>
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-1.5 text-[11px] text-[var(--text-2)]">
            <Activity className="w-3.5 h-3.5 text-[var(--ws-accent-text)] shrink-0" />
            <span className="flex-1 truncate">{tx('Filter Tenant · Rule Level · Rentang WIB → Masuk Form', 'Filter Tenant · Rule Level · WIB Range → Load to Form')}</span>
          </div>
        </div>
      )}

      {/* Step 1: Antrian & Analisis */}
      {stepIndex === 1 && (
        <div className="p-4 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-[var(--text)]">{tx('Batch Aktif #204', 'Active Batch #204')}</span>
            <span className="font-mono-tabular text-[11px] px-2 py-0.5 rounded-full bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]">
              RUNNING
            </span>
          </div>
          <div className="space-y-2">
            {[
              { label: tx('1. Ekstrak & Kelompokkan Alert', '1. Parse & Group Alerts'), pct: '100%', done: true },
              { label: tx('2. Susun Draf Laporan Terstruktur', '2. Draft Structured Report'), pct: '74%', done: false },
              { label: tx('3. Kirim ke Meja Approval', '3. Hand off to Approval'), pct: '0%', done: false },
            ].map((row) => (
              <div key={row.label} className="space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-[var(--text-2)]">{row.label}</span>
                  <span className="font-mono-tabular text-[var(--muted)]">{row.pct}</span>
                </div>
                <div className="h-2 rounded-full bg-[var(--control)] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${
                      row.done ? 'bg-[var(--green)]' : row.pct === '0%' ? 'bg-transparent' : 'bg-[var(--ws-accent)]'
                    }`}
                    style={{ width: row.pct }}
                  />
                </div>
              </div>
            ))}
          </div>
          <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 flex items-center justify-between text-[11px]">
            <span className="text-[var(--muted)]">{tx('Status berikutnya', 'Next state')}</span>
            <span className="font-mono-tabular font-semibold text-[var(--ws-accent-text)]">READY → APPROVAL</span>
          </div>
        </div>
      )}

      {/* Step 2: Review & Approval */}
      {stepIndex === 2 && (
        <div className="p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-[var(--text)] truncate">
                {tx('Laporan Insiden · SQL Injection Probe', 'Incident Report · SQL Injection Probe')}
              </div>
              <div className="text-[11px] text-[var(--muted)]">{tx('Pratinjau PDF siap ditinjau', 'PDF preview ready for review')}</div>
            </div>
            <span className="shrink-0 inline-flex items-center gap-1 font-mono-tabular text-[11px] px-2 py-0.5 rounded-full bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]">
              <Clock className="w-3 h-3" />
              SLA 12:40
            </span>
          </div>
          <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-2.5 space-y-1.5">
            <div className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-[var(--ws-accent-text)]">
              <BookMarked className="w-3.5 h-3.5" />
              {tx('Library Saran terpasang', 'Recommendation Library snippet')}
            </div>
            <div className="h-2 w-4/5 rounded bg-[var(--line-strong)]/60" />
            <div className="h-2 w-3/5 rounded bg-[var(--line)]" />
          </div>
          <div className="flex items-center justify-end gap-2">
            <span className="px-2.5 py-1 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[11px] font-semibold text-[var(--rose)]">
              {tx('Tolak / Revisi', 'Reject / Revise')}
            </span>
            <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[var(--green-line)] bg-[var(--green-bg)] text-[11px] font-semibold text-[var(--green)]">
              <CheckCircle2 className="w-3 h-3" />
              {tx('Setujui', 'Approve')}
            </span>
          </div>
        </div>
      )}

      {/* Step 3: Distribusi & Kirim Email */}
      {stepIndex === 3 && (
        <div className="p-4 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text)]">
              <Mail className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" />
              {tx('Laporan Resmi PDF · Siap Kirim', 'Official PDF Report · Dispatched')}
            </span>
            <span className="font-mono-tabular text-[11px] px-2 py-0.5 rounded-full bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)]">
              SENT
            </span>
          </div>
          <div className="space-y-2">
            {[
              { target: 'sec-team@tenant.example', note: tx('Kirim utama', 'Primary dispatch') },
              { target: 'lead-soc@internal.example', note: tx('Teruskan manual', 'Manual forward') },
            ].map((row) => (
              <div
                key={row.target}
                className="flex items-center justify-between gap-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 text-[11px]"
              >
                <div className="min-w-0">
                  <div className="font-mono-tabular text-[var(--text)] truncate">{row.target}</div>
                  <div className="text-[10px] text-[var(--muted)]">{row.note}</div>
                </div>
                <Send className="w-3.5 h-3.5 text-[var(--green)] shrink-0" />
              </div>
            ))}
          </div>
          <div className="flex items-center gap-1.5 text-[11px] text-[var(--muted)]">
            <ShieldCheck className="w-3.5 h-3.5 text-[var(--green)] shrink-0" />
            <span>{tx('Lampiran PDF & catatan pengiriman tersimpan rapi', 'PDF attachment and dispatch log saved')}</span>
          </div>
        </div>
      )}

      {/* Step 4: Arsip, Actor Search & Statistik */}
      {stepIndex === 4 && (
        <div className="p-4 space-y-3">
          <div className="flex items-center gap-2 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] px-3 py-1.5 text-xs">
            <Search className="w-3.5 h-3.5 text-[var(--muted)] shrink-0" />
            <span className="font-mono-tabular text-[var(--text)]">203.0.113.0/24</span>
            <span className="ml-auto text-[10px] font-mono-tabular px-1.5 py-0.5 rounded bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]">
              3 cases
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-2.5 space-y-1">
              <div className="text-[10px] text-[var(--muted)]">{tx('Arsip Riwayat', 'Case History')}</div>
              <div className="font-mono-tabular text-base font-bold text-[var(--text)]">128</div>
              <div className="text-[10px] text-[var(--green)]">{tx('Tercari penuh', 'Full-text searchable')}</div>
            </div>
            <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-2.5 space-y-1">
              <div className="inline-flex items-center gap-1 text-[10px] text-[var(--muted)]">
                <BarChart3 className="w-3 h-3 text-[var(--ws-accent-text)]" />
                {tx('Streak Tim', 'Team Streak')}
              </div>
              <div className="font-mono-tabular text-base font-bold text-[var(--text)]">14d</div>
              <div className="flex items-center gap-1">
                {[1, 1, 1, 1, 1, 0.7].map((op, i) => (
                  <span
                    key={i}
                    className="h-1.5 flex-1 rounded-full bg-[var(--ws-accent)]"
                    style={{ opacity: op }}
                  />
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
