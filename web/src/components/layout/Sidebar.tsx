import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  BarChart3,
  BookMarked,
  CheckCircle2,
  Clock,
  Inbox,
  Info,
  Layers,
  Mail,
  Search,
  Settings2,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react';
import type { ComponentType, MouseEvent } from 'react';
import { getSocFeedOverview, listApprovals, listQueue } from '../../lib/api';
import { navPath } from '../../lib/router';
import type { WorkspaceKey } from './Topbar';
import { useI18n } from '../../lib/i18n';

export type NavKey =
  | 'dedup'
  | 'queue'
  | 'history'
  | 'approvals'
  | 'email'
  | 'recommendations'
  | 'stats'
  | 'wazuh'
  | 'actors'
  | 'studio'
  | 'console'
  | 'settings'
  | 'about';

interface NavItem {
  key: NavKey;
  labelId: string;
  labelEn: string;
  icon: ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

const OPS_ITEMS: NavItem[] = [
  { key: 'queue', labelId: 'Antrian', labelEn: 'Queue', icon: Inbox },
  { key: 'history', labelId: 'Riwayat', labelEn: 'History', icon: Clock },
  { key: 'approvals', labelId: 'Approval', labelEn: 'Approval', icon: CheckCircle2 },
  { key: 'stats', labelId: 'Statistik', labelEn: 'Statistics', icon: BarChart3 },
  { key: 'wazuh', labelId: 'Wazuh Hit', labelEn: 'Wazuh Hit', icon: Activity },
  { key: 'dedup', labelId: 'Deduplication', labelEn: 'Deduplication', icon: Layers },
  { key: 'recommendations', labelId: 'Library Saran', labelEn: 'Recommendation Library', icon: BookMarked },
  { key: 'email', labelId: 'Kirim Email', labelEn: 'Send Email', icon: Mail },
];

const SYS_ITEMS: NavItem[] = [
  { key: 'actors', labelId: 'Cari Actor', labelEn: 'Actor Search', icon: Search },
  { key: 'studio', labelId: 'Pipeline Studio', labelEn: 'Pipeline Studio', icon: SlidersHorizontal, adminOnly: true },
  { key: 'console', labelId: 'Konsol & Health', labelEn: 'Console & Health', icon: Terminal },
  { key: 'settings', labelId: 'Pengaturan', labelEn: 'Settings', icon: Settings2, adminOnly: true },
  { key: 'about', labelId: 'Tentang', labelEn: 'About', icon: Info },
];

interface SidebarProps {
  open: boolean;
  onCloseMobile?: () => void;
  activeNav: NavKey;
  onSelectNav: (key: NavKey) => void;
  isAdmin: boolean;
  workspace: WorkspaceKey;
  sseConnected: boolean;
}

export function Sidebar({
  open,
  onCloseMobile,
  activeNav,
  onSelectNav,
  isAdmin,
  workspace,
  sseConnected,
}: SidebarProps) {
  const { tx } = useI18n();
  const queueQ = useQuery({
    queryKey: ['queue', workspace],
    queryFn: () => listQueue(workspace),
    refetchInterval: sseConnected ? 60000 : 12000,
    refetchIntervalInBackground: false,
  });

  const approvalsQ = useQuery({
    queryKey: ['approvals', 'badge', workspace],
    queryFn: () => listApprovals({ workspace, status: 'pending', limit: 1, summary: true }),
    staleTime: 15_000,
    refetchInterval: sseConnected ? 60000 : 12000,
    refetchIntervalInBackground: false,
  });

  const dedupBadgeQ = useQuery({
    queryKey: ['soc-feed', 'badge', workspace],
    queryFn: () => getSocFeedOverview({ workspace, range: '24h', status: 'active_no_fp' }),
    enabled: activeNav !== 'dedup',
    staleTime: 30_000,
    retry: false,
    refetchInterval: sseConnected ? 60000 : 30000,
    refetchIntervalInBackground: false,
  });

  const queueCount = (queueQ.data?.items ?? []).filter((r) =>
    ['queued', 'running', 'delivering'].includes(r.status),
  ).length;
  const pendingApprovalCount = approvalsQ.data?.counts.pending ?? 0;
  const dedupClusterCount = dedupBadgeQ.data?.totalClusters ?? 0;

  const getBadge = (key: NavKey): string | undefined => {
    if (key === 'dedup') return dedupClusterCount > 0 ? String(dedupClusterCount) : undefined;
    if (key === 'queue') return String(queueCount);
    if (key === 'approvals') return String(pendingApprovalCount);
    return undefined;
  };

  const renderGroup = (title: string, items: NavItem[]) => {
    const visible = items.filter((item) => !item.adminOnly || isAdmin);
    if (visible.length === 0) return null;

    const handleLinkClick = (e: MouseEvent<HTMLAnchorElement>, key: NavKey) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
        return;
      }
      e.preventDefault();
      onSelectNav(key);
    };

    return (
      <div className="space-y-1">
        <div className="px-3 py-1 text-xs font-semibold uppercase tracking-wider text-[var(--muted)]">
          {title}
        </div>
        <ul className="space-y-1">
          {visible.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.key;
            const badge = getBadge(item.key);
            const href = navPath(item.key);
            return (
              <li key={item.key}>
                <a
                  href={href}
                  data-tour={`nav-${item.key}`}
                  onClick={(e) => handleLinkClick(e, item.key)}
                  aria-current={active ? 'page' : undefined}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-sm transition-colors ${
                    active
                      ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold border border-[var(--ws-accent-line)]'
                      : 'text-[var(--text-2)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)] border border-transparent'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{tx(item.labelId, item.labelEn)}</span>
                  </span>
                  {badge !== undefined && (
                    <span
                      className={`font-mono-tabular text-xs px-2 py-0.5 rounded-full ${
                        item.key === 'approvals' && pendingApprovalCount > 0
                          ? 'bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]'
                          : 'bg-[var(--control)] text-[var(--text-2)]'
                      }`}
                    >
                      {badge}
                    </span>
                  )}
                </a>
              </li>
            );
          })}
        </ul>
      </div>
    );
  };

  return (
    <>
      <div
        onClick={onCloseMobile}
        aria-hidden="true"
        className={`fixed inset-x-0 top-14 bottom-0 z-20 bg-slate-950/35 backdrop-blur-[2px] lg:hidden transition-opacity duration-300 ${
          open ? 'opacity-100' : 'opacity-0 pointer-events-none'
        }`}
      />
      <aside
        data-tour="sidebar-nav"
        inert={!open}
        className={`fixed top-14 bottom-0 left-0 z-30 lg:static lg:z-auto shrink-0 border-r border-[var(--line)] bg-[var(--shell)] backdrop-blur-md overflow-hidden transition-[width,opacity,transform,border-color] duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] ${
          open
            ? 'w-[228px] opacity-100 translate-x-0'
            : 'w-[228px] -translate-x-full opacity-0 pointer-events-none lg:w-0 lg:translate-x-0 lg:border-r-transparent'
        }`}
      >
        <div className="w-[228px] h-full overflow-y-auto p-3">
          <nav aria-label={tx('Navigasi utama', 'Main navigation')} className="space-y-5">
            {renderGroup(tx('Operasi', 'Operations'), OPS_ITEMS)}
            <div className="border-t border-[var(--line)]" />
            {renderGroup(tx('Intelijen & Sistem', 'Intelligence & System'), SYS_ITEMS)}
          </nav>
        </div>
      </aside>
    </>
  );
}
