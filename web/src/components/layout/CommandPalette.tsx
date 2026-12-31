import { ArrowRight, Search, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../lib/i18n';
import { NativeDialog } from '../ui/Primitives';
import type { NavKey } from './Sidebar';

const MENU_OPTIONS: Array<{ key: NavKey; labelId: string; labelEn: string; hintId: string; hintEn: string; adminOnly?: boolean }> = [
  { key: 'queue', labelId: 'Antrian', labelEn: 'Queue', hintId: 'Submit batch alert, pilih GPU & pantau eksekusi antrean', hintEn: 'Submit alert batches, select GPU & monitor queue execution' },
  { key: 'history', labelId: 'Riwayat Case', labelEn: 'Case History', hintId: 'Pencarian isi laporan Markdown & filter waktu WIB', hintEn: 'Search Markdown report content & filter WIB time range' },
  { key: 'approvals', labelId: 'Approval', labelEn: 'Approval', hintId: 'Review laporan, Enlarge reader, Revisi AI & Delivery Channels', hintEn: 'Review reports, Enlarge reader, AI Revision & Delivery Channels' },
  { key: 'stats', labelId: 'Statistik & Streak', labelEn: 'Statistics & Streak', hintId: 'KPI personal, Burning Shield streak WIB & Leaderboard PP', hintEn: 'Personal KPIs, Burning Shield WIB streak & Avatar Leaderboard' },
  { key: 'wazuh', labelId: 'Wazuh Hit Counter', labelEn: 'Wazuh Hit Counter', hintId: 'Agregasi alert per tenant/grup, severity & Top Agent/Rule', hintEn: 'Alert aggregation by tenant/group, severity & Top Agent/Rule' },
  { key: 'dedup', labelId: 'Deduplication (Bento Feed)', labelEn: 'Deduplication (Bento Feed)', hintId: '6 blok Bento simetris, Split-View Raw JSON & muat ke Form Antrian', hintEn: '6 symmetric Bento blocks, Split-View Raw JSON & load to Queue Form' },
  { key: 'recommendations', labelId: 'Library Saran', labelEn: 'Recommendation Library', hintId: 'Kelola & rakit blok rekomendasi plug-and-play untuk Seksi 7', hintEn: 'Manage & assemble plug-and-play recommendation blocks for Section 7' },
  { key: 'email', labelId: 'Kirim Email', labelEn: 'Send Email', hintId: 'Kirim ulang atau teruskan laporan PDF ke email default / khusus tenant', hintEn: 'Resend or forward PDF reports to default / tenant emails' },
  { key: 'actors', labelId: 'Cari Actor / IP', labelEn: 'Search Actor / IP', hintId: 'Analitik serangan IPv4/IPv6/CIDR, riwayat kasus & Threat Intel', hintEn: 'IPv4/IPv6/CIDR attack analytics, case history & Threat Intel' },
  { key: 'studio', labelId: 'Pipeline Studio', labelEn: 'Pipeline Studio', hintId: 'Alur stage/channel, 9 prompt modular, versi & preset GPU', hintEn: 'Stage/channel flow, 9 modular prompts, versions & GPU presets', adminOnly: true },
  { key: 'console', labelId: 'Konsol & Health', labelEn: 'Console & Health', hintId: 'Health Matrix, Inspeksi Step, Konsol SSE & Audit Trail', hintEn: 'Health Matrix, Step Inspector, SSE Console & Audit Trail' },
  { key: 'settings', labelId: 'Pengaturan', labelEn: 'Settings', hintId: 'Tenant, Wazuh, Google OAuth2 Vault, GPU Node & User', hintEn: 'Tenants, Wazuh, Google OAuth2 Vault, GPU Nodes & Users', adminOnly: true },
  { key: 'about', labelId: 'Tentang Mecoptera', labelEn: 'About Mecoptera', hintId: 'Panduan singkat, alur kerja interaktif, peta fitur & tutorial Femme', hintEn: 'Quick guide, interactive workflow, feature map & Femme tutorial' },
];

const IP_OR_CIDR_HINT = /^[0-9a-fA-F.:/]+$/;

export function CommandPalette({
  open,
  onClose,
  isAdmin,
  onNavigate,
  onLookupActor,
}: {
  open: boolean;
  onClose: () => void;
  isAdmin: boolean;
  onNavigate: (key: NavKey) => void;
  onLookupActor: (query: string) => void;
}) {
  const { tx } = useI18n();
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      window.setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  const q = query.trim().toLowerCase();
  const looksLikeIP = q.length >= 3 && IP_OR_CIDR_HINT.test(q) && (q.includes('.') || q.includes(':'));
  const filteredMenus = MENU_OPTIONS.filter(
    (m) =>
      (!m.adminOnly || isAdmin) &&
      (!q ||
        m.labelId.toLowerCase().includes(q) ||
        m.labelEn.toLowerCase().includes(q) ||
        m.hintId.toLowerCase().includes(q) ||
        m.hintEn.toLowerCase().includes(q)),
  );

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      ariaLabel={tx('Pencarian cepat', 'Quick search')}
      variant="top"
      panelClassName="w-full max-w-lg rounded-xl bg-[var(--surface-solid)] border border-[var(--line-strong)] shadow-2xl overflow-hidden"
    >
      <div className="px-3.5 py-2.5 border-b border-[var(--line)] flex items-center gap-2.5 bg-[var(--surface-2)] focus-within:ring-2 focus-within:ring-inset focus-within:ring-[var(--ws-accent)]">
        <Search className="w-4 h-4 text-[var(--muted)]" aria-hidden="true" />
        <input
          ref={inputRef}
          autoFocus
          value={query}
          aria-label={tx('Ketik IP, CIDR, atau nama halaman', 'Type an IP, CIDR, or page name')}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== 'Enter') return;
            if (e.nativeEvent.isComposing || e.keyCode === 229) return;
            e.preventDefault();
            if (looksLikeIP) {
              onLookupActor(query.trim());
              onClose();
            } else if (filteredMenus.length > 0) {
              onNavigate(filteredMenus[0].key);
              onClose();
            }
          }}
          placeholder={tx('Ketik IP (185.220.101.44 / /24) atau nama halaman...', 'Type an IP (203.0.113.42 / /24) or page name...')}
          className="flex-1 bg-transparent text-sm text-[var(--text)] focus:outline-none"
        />
        <button type="button" onClick={onClose} aria-label={tx('Tutup', 'Close')}>
          <X className="w-4 h-4 text-[var(--muted)]" />
        </button>
      </div>

      <div className="max-h-80 overflow-y-auto p-2 space-y-1">
        {looksLikeIP && (
          <button
            type="button"
            onClick={() => {
              onLookupActor(query.trim());
              onClose();
            }}
            className="w-full px-3 py-2 rounded-lg bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] text-left flex items-center justify-between text-xs"
          >
            <span>
              {tx('Cari Actor IP / CIDR', 'Search Actor IP / CIDR')} <strong className="font-mono-tabular">{query.trim()}</strong>
            </span>
            <ArrowRight className="w-3.5 h-3.5 text-[var(--ws-accent-text)]" />
          </button>
        )}

        {filteredMenus.map((m) => (
          <button
            key={m.key}
            type="button"
            onClick={() => {
              onNavigate(m.key);
              onClose();
            }}
            className="w-full px-3 py-2 rounded-lg hover:bg-[var(--surface-hover)] text-left flex items-center justify-between gap-3 transition-colors"
          >
            <div>
              <div className="text-xs font-semibold text-[var(--text)]">{tx(m.labelId, m.labelEn)}</div>
              <div className="text-xs text-[var(--muted)]">{tx(m.hintId, m.hintEn)}</div>
            </div>
            <ArrowRight className="w-3.5 h-3.5 text-[var(--muted)] shrink-0" />
          </button>
        ))}
      </div>
    </NativeDialog>
  );
}
