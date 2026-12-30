import { useCallback, useEffect, useState } from 'react';
import type { NavKey } from '../components/layout/Sidebar';

export interface RouteState {
  nav: NavKey;
  tab?: string;
  approvalId?: string;
  approvalStatus?: string;
  page?: number;
  reportId?: string;
  inspectRunId?: string;
  query?: string;
  emailSource?: 'history' | 'approval' | 'run';
  emailId?: string;
  dedupBlock?: string;
  dedupCategory?: string;
}

const VALID_DEDUP_BLOCKS: Record<string, string> = {
  all: 'Semua Blok',
  malware_c2: 'Malware, Ransomware & C2',
  web_attack: 'Web Attack & Intrusion',
  auth_credential: 'Auth & Credential',
  recon_discovery: 'Recon & Discovery',
  cve_vuln: 'CVE & Vulnerability',
  system_ops: 'System, Cloud & Ops',
};

const NAV_TITLES: Record<NavKey, string> = {
  dedup: 'Deduplication',
  queue: 'Antrian',
  history: 'Riwayat',
  approvals: 'Approval',
  email: 'Kirim Email',
  recommendations: 'Library Saran',
  stats: 'Statistik',
  wazuh: 'Wazuh Hit',
  actors: 'Cari Actor',
  studio: 'Pipeline Studio',
  console: 'Konsol & Health',
  settings: 'Pengaturan',
  about: 'Tentang',
};

const NAV_TO_PATH: Record<NavKey, string> = {
  dedup: '/deduplication',
  queue: '/antrian',
  history: '/riwayat',
  approvals: '/approval',
  email: '/kirim-email',
  recommendations: '/library-saran',
  stats: '/statistik',
  wazuh: '/wazuh-hit',
  actors: '/cari-actor',
  studio: '/pipeline-studio',
  console: '/konsol-health',
  settings: '/pengaturan',
  about: '/tentang',
};

const PATH_TO_NAV: Record<string, NavKey> = {
  '/': 'queue',
  '/deduplication': 'dedup',
  '/dedup': 'dedup',
  '/antrian': 'queue',
  '/queue': 'queue',
  '/riwayat': 'history',
  '/history': 'history',
  '/approval': 'approvals',
  '/approvals': 'approvals',
  '/kirim-email': 'email',
  '/email': 'email',
  '/library-saran': 'recommendations',
  '/recommendations': 'recommendations',
  '/statistik': 'stats',
  '/stats': 'stats',
  '/wazuh-hit': 'wazuh',
  '/wazuh': 'wazuh',
  '/cari-actor': 'actors',
  '/actors': 'actors',
  '/pipeline-studio': 'studio',
  '/studio': 'studio',
  '/konsol-health': 'console',
  '/console': 'console',
  '/troubleshooting': 'console',
  '/pengaturan': 'settings',
  '/settings': 'settings',
  '/tentang': 'about',
  '/about': 'about',
};

export interface NavOptions {
  tab?: string;
  approvalId?: string;
  approvalStatus?: string;
  page?: number;
  reportId?: string;
  inspectRunId?: string;
  query?: string;
  emailSource?: 'history' | 'approval' | 'run';
  emailId?: string;
  dedupBlock?: string;
  dedupCategory?: string;
  replace?: boolean;
}

export function navPath(nav: NavKey, opts?: NavOptions): string {
  let base = NAV_TO_PATH[nav] || '/antrian';
  const sp = new URLSearchParams();
  const pageNum = opts?.page && opts.page > 1 ? Math.floor(opts.page) : undefined;

  if (nav === 'dedup' && opts?.dedupBlock && VALID_DEDUP_BLOCKS[opts.dedupBlock]) {
    base = `/deduplication/${encodeURIComponent(opts.dedupBlock)}`;
    if (opts.dedupCategory && opts.dedupCategory !== 'all') {
      sp.set('category', opts.dedupCategory);
    }
    if (pageNum) sp.set('page', String(pageNum));
  } else if (nav === 'history') {
    if (opts?.reportId) {
      base = `/riwayat/laporan-${encodeURIComponent(opts.reportId)}`;
      if (pageNum) sp.set('page', String(pageNum));
    } else if (opts?.inspectRunId) {
      base = `/riwayat/inspect-${encodeURIComponent(opts.inspectRunId)}`;
      if (pageNum) sp.set('page', String(pageNum));
    } else if (pageNum) {
      base = `/riwayat/page=${pageNum}`;
    }
  } else if (nav === 'approvals') {
    if (opts?.approvalId) {
      base = `/approval/${encodeURIComponent(opts.approvalId)}`;
      if (pageNum) sp.set('page', String(pageNum));
    } else if (pageNum) {
      base = `/approval/page=${pageNum}`;
    }
    if (opts?.approvalStatus && opts.approvalStatus !== 'pending') {
      sp.set('status', opts.approvalStatus);
    }
  }

  if ((nav === 'console' || nav === 'settings') && opts?.tab) {
    sp.set('tab', opts.tab);
  }
  if (nav === 'actors' && opts?.query) {
    sp.set('q', opts.query);
  }
  if (nav === 'email' && opts?.emailSource && opts?.emailId) {
    sp.set('source', opts.emailSource);
    sp.set('id', opts.emailId);
  }
  const qs = sp.toString();
  return qs ? `${base}?${qs}` : base;
}

function parsePositiveInt(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= 1 ? n : undefined;
}

function isKnownRoutePath(lower: string): boolean {
  if (PATH_TO_NAV[lower] !== undefined) return true;
  return (
    lower.startsWith('/deduplication/') ||
    lower.startsWith('/dedup/') ||
    lower.startsWith('/riwayat/') ||
    lower.startsWith('/history/') ||
    lower.startsWith('/approval/') ||
    lower.startsWith('/approvals/')
  );
}

export function parseLocation(pathname: string, search: string): RouteState {
  const rawPath = (pathname || '/').replace(/\/+$/, '') || '/';
  const lower = rawPath.toLowerCase();
  const sp = new URLSearchParams(search || '');
  const queryPage = parsePositiveInt(sp.get('page'));
  const approvalStatus = sp.get('status') || undefined;

  for (const prefix of ['/deduplication/', '/dedup/']) {
    if (lower.startsWith(prefix)) {
      const rest = rawPath.slice(prefix.length);
      const blockSlug = decodeURIComponent(rest.split('/')[0] || '').toLowerCase();
      if (VALID_DEDUP_BLOCKS[blockSlug]) {
        const catRaw = sp.get('category');
        return {
          nav: 'dedup',
          dedupBlock: blockSlug,
          dedupCategory: catRaw && catRaw !== 'all' ? catRaw : undefined,
          page: queryPage,
        };
      }
      return { nav: 'dedup' };
    }
  }

  for (const prefix of ['/riwayat/', '/history/']) {
    if (lower.startsWith(prefix)) {
      const rest = rawPath.slice(prefix.length);
      const restLower = rest.toLowerCase();
      if (restLower.startsWith('page=')) {
        const p = parsePositiveInt(rest.slice('page='.length)) ?? 1;
        return { nav: 'history', page: p };
      }
      if (restLower.startsWith('laporan-')) {
        const id = decodeURIComponent(rest.slice('laporan-'.length));
        return { nav: 'history', reportId: id || undefined, page: queryPage };
      }
      if (restLower.startsWith('inspect-')) {
        const id = decodeURIComponent(rest.slice('inspect-'.length));
        return { nav: 'history', inspectRunId: id || undefined, page: queryPage };
      }
      return { nav: 'history', page: queryPage };
    }
  }

  for (const prefix of ['/approval/', '/approvals/']) {
    if (lower.startsWith(prefix)) {
      const rest = rawPath.slice(prefix.length);
      if (rest.toLowerCase().startsWith('page=')) {
        const p = parsePositiveInt(rest.slice('page='.length)) ?? 1;
        return { nav: 'approvals', page: p, approvalStatus };
      }
      const id = decodeURIComponent(rest);
      return { nav: 'approvals', approvalId: id || undefined, page: queryPage, approvalStatus };
    }
  }

  const nav = PATH_TO_NAV[lower] ?? 'queue';
  const tab = sp.get('tab') || undefined;
  const query = sp.get('q') || undefined;
  const srcRaw = sp.get('source');
  const emailSource = srcRaw === 'history' || srcRaw === 'approval' || srcRaw === 'run' ? srcRaw : undefined;
  const emailId = sp.get('id') || undefined;
  return {
    nav,
    tab,
    page: nav === 'history' || nav === 'approvals' ? queryPage : undefined,
    approvalStatus: nav === 'approvals' ? approvalStatus : undefined,
    query,
    emailSource,
    emailId,
  };
}

export function useAppRouter() {
  const [route, setRoute] = useState<RouteState>(() =>
    parseLocation(window.location.pathname, window.location.search),
  );

  useEffect(() => {
    const label = NAV_TITLES[route.nav];
    if (route.nav === 'dedup' && route.dedupBlock && VALID_DEDUP_BLOCKS[route.dedupBlock]) {
      const blockLabel = VALID_DEDUP_BLOCKS[route.dedupBlock];
      document.title = `${blockLabel} · Deduplication · Mecoptera`;
    } else if (label) {
      document.title = `${label} · Mecoptera`;
    } else {
      document.title = 'Mecoptera';
    }
  }, [route.nav, route.dedupBlock]);

  useEffect(() => {
    // Canonicalize `/` or unknown paths to `/antrian` on initial load without adding history entry.
    const rawPath = (window.location.pathname || '/').replace(/\/+$/, '') || '/';
    const lower = rawPath.toLowerCase();
    const parsed = parseLocation(window.location.pathname, window.location.search);
    const canonical = navPath(parsed.nav, {
      tab: parsed.tab,
      approvalId: parsed.approvalId,
      approvalStatus: parsed.approvalStatus,
      page: parsed.page,
      reportId: parsed.reportId,
      inspectRunId: parsed.inspectRunId,
      query: parsed.query,
      emailSource: parsed.emailSource,
      emailId: parsed.emailId,
      dedupBlock: parsed.dedupBlock,
      dedupCategory: parsed.dedupCategory,
    });
    if (window.location.pathname === '/' || !isKnownRoutePath(lower)) {
      window.history.replaceState(null, '', canonical);
      setRoute(parsed);
    }

    const onPop = () => {
      setRoute(parseLocation(window.location.pathname, window.location.search));
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((nav: NavKey, opts?: NavOptions) => {
    const target = navPath(nav, opts);
    const current = window.location.pathname + window.location.search;
    if (target !== current) {
      if (opts?.replace) {
        window.history.replaceState(null, '', target);
      } else {
        window.history.pushState(null, '', target);
      }
    }
    setRoute({
      nav,
      tab: opts?.tab,
      approvalId: opts?.approvalId,
      approvalStatus: opts?.approvalStatus,
      page: opts?.page,
      reportId: opts?.reportId,
      inspectRunId: opts?.inspectRunId,
      query: opts?.query,
      emailSource: opts?.emailSource,
      emailId: opts?.emailId,
      dedupBlock: opts?.dedupBlock,
      dedupCategory: opts?.dedupCategory,
    });
  }, []);

  return { route, navigate };
}
