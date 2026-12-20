import { useSyncExternalStore } from 'react';

export type WorkspaceThemeKey = 'asoc' | 'soc' | 'poc';
export type WorkspaceEffectKey = 'snow' | 'fireworks' | 'fireflies' | 'comet' | 'none';

export interface WorkspaceAppearanceConfig {
  accentHex: string | null;
  effect: WorkspaceEffectKey;
}

export type WorkspaceAppearanceMap = Record<WorkspaceThemeKey, WorkspaceAppearanceConfig>;

export interface ColorPalettePreset {
  id: string;
  label: string;
  hex: string;
}

export interface WorkspaceEffectOption {
  key: WorkspaceEffectKey;
  label: string;
  description: string;
  isNew?: boolean;
}

export const WORKSPACE_APPEARANCE_STORAGE_PREFIX = 'mecoptera.ui.workspaceThemes.v2:';

function storageKeyForUser(userId: string): string {
  return `${WORKSPACE_APPEARANCE_STORAGE_PREFIX}${userId}`;
}

export const DEFAULT_WORKSPACE_ACCENT_HEX: Record<WorkspaceThemeKey, string> = {
  asoc: '#0ea5e9',
  soc: '#6366f1',
  poc: '#d97706',
};

export const DEFAULT_WORKSPACE_APPEARANCE: WorkspaceAppearanceMap = {
  asoc: { accentHex: null, effect: 'snow' },
  soc: { accentHex: null, effect: 'fireworks' },
  poc: { accentHex: null, effect: 'fireflies' },
};

export const COLOR_PALETTE_PRESETS: ColorPalettePreset[] = [
  { id: 'glacier-sky', label: 'Glacier Sky', hex: '#0ea5e9' },
  { id: 'indigo-matsuri', label: 'Indigo Matsuri', hex: '#6366f1' },
  { id: 'honey-amber', label: 'Honey Amber', hex: '#d97706' },
  { id: 'emerald-mint', label: 'Emerald Mint', hex: '#10b981' },
  { id: 'teal-aurora', label: 'Teal Aurora', hex: '#14b8a6' },
  { id: 'royal-violet', label: 'Royal Violet', hex: '#8b5cf6' },
  { id: 'rose-sakura', label: 'Rose Sakura', hex: '#f43f5e' },
  { id: 'crimson-flame', label: 'Crimson Flame', hex: '#ef4444' },
  { id: 'fuchsia-neon', label: 'Fuchsia Neon', hex: '#d946ef' },
  { id: 'ocean-cobalt', label: 'Ocean Cobalt', hex: '#2563eb' },
  { id: 'lime-moss', label: 'Lime Moss', hex: '#65a30d' },
  { id: 'slate-titanium', label: 'Slate Titanium', hex: '#64748b' },
];

export const WORKSPACE_EFFECT_OPTIONS: WorkspaceEffectOption[] = [
  { key: 'snow', label: 'Salju', description: 'Kristal & bokeh salju lembut (default ASOC).' },
  { key: 'fireworks', label: 'Kembang Api', description: 'Bintang malam, awan lembut & ledakan festival (default SOC).' },
  { key: 'fireflies', label: 'Kunang-kunang', description: 'Cahaya kunang-kunang hangat mengambang (default POC).' },
  { key: 'comet', label: 'Comet Rain', description: 'Hujan komet diagonal bercahaya dengan bintang berkelip.', isNew: true },
  { key: 'none', label: 'Tanpa Animasi', description: 'Matikan kanvas latar untuk performa maksimal.' },
];

const VALID_EFFECTS: ReadonlySet<string> = new Set(['snow', 'fireworks', 'fireflies', 'comet', 'none']);

const OVERRIDABLE_THEME_VARS: readonly string[] = [
  '--bg',
  '--shell',
  '--topbar-bg',
  '--surface',
  '--surface-2',
  '--surface-solid',
  '--surface-hover',
  '--control',
  '--control-hover',
  '--switch-track',
  '--glass-border',
  '--glass-specular',
  '--frost-corner',
  '--frost-rim-mid',
  '--grid-line',
  '--aurora-1',
  '--aurora-2',
  '--aurora-3',
  '--line',
  '--line-strong',
  '--text',
  '--text-2',
  '--muted',
  '--primary-bg',
  '--primary-hover',
  '--primary-ink',
  '--ws-accent',
  '--ws-accent-text',
  '--ws-accent-soft',
  '--ws-accent-line',
  '--mascot-screen-bg',
  '--mascot-screen-grid',
  '--mascot-bezel',
  '--mascot-bezel-bar',
];

function clamp(n: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, n));
}

export function normalizeHex(input: string): string | null {
  const clean = input.trim().replace(/^#/, '');
  if (/^[0-9a-fA-F]{3}$/.test(clean)) {
    const r = clean[0];
    const g = clean[1];
    const b = clean[2];
    return `#${r}${r}${g}${g}${b}${b}`.toLowerCase();
  }
  if (/^[0-9a-fA-F]{6}$/.test(clean)) {
    return `#${clean.toLowerCase()}`;
  }
  return null;
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const norm = normalizeHex(hex) ?? '#0ea5e9';
  const num = parseInt(norm.slice(1), 16);
  return {
    r: (num >> 16) & 255,
    g: (num >> 8) & 255,
    b: num & 255,
  };
}

export function hexToHsl(hex: string): { h: number; s: number; l: number } {
  const { r: rr, g: gg, b: bb } = hexToRgb(hex);
  const r = rr / 255;
  const g = gg / 255;
  const b = bb / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  let h = 0;
  let s = 0;

  if (max !== min) {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    switch (max) {
      case r:
        h = (g - b) / d + (g < b ? 6 : 0);
        break;
      case g:
        h = (b - r) / d + 2;
        break;
      default:
        h = (r - g) / d + 4;
        break;
    }
    h *= 60;
  }

  return {
    h: Math.round(h),
    s: Math.round(s * 100),
    l: Math.round(l * 100),
  };
}

export function hslToHex(h: number, s: number, l: number): string {
  const hh = ((h % 360) + 360) % 360;
  const ss = clamp(s, 0, 100) / 100;
  const ll = clamp(l, 0, 100) / 100;
  const c = (1 - Math.abs(2 * ll - 1)) * ss;
  const x = c * (1 - Math.abs(((hh / 60) % 2) - 1));
  const m = ll - c / 2;
  let r = 0;
  let g = 0;
  let b = 0;

  if (hh < 60) {
    r = c;
    g = x;
  } else if (hh < 120) {
    r = x;
    g = c;
  } else if (hh < 180) {
    g = c;
    b = x;
  } else if (hh < 240) {
    g = x;
    b = c;
  } else if (hh < 300) {
    r = x;
    b = c;
  } else {
    r = c;
    b = x;
  }

  const toHex = (v: number) => Math.round((v + m) * 255).toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

function hslToRgba(h: number, s: number, l: number, a: number): string {
  const { r, g, b } = hexToRgb(hslToHex(h, s, l));
  return `rgba(${r}, ${g}, ${b}, ${a})`;
}

function relativeLuminance(hex: string): number {
  const { r, g, b } = hexToRgb(hex);
  const chan = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b);
}

function contrastInk(bgHex: string): string {
  return relativeLuminance(bgHex) > 0.36 ? '#071019' : '#ffffff';
}

export function computeWorkspaceCssVars(accentHex: string, isDark: boolean): Record<string, string> {
  const norm = normalizeHex(accentHex) ?? '#0ea5e9';
  const { h, s } = hexToHsl(norm);
  const sat = clamp(s, 14, 95);
  const softSat = Math.round(sat * 0.45);

  if (isDark) {
    const primaryBg = hslToHex(h, clamp(sat, 22, 88), 52);
    const primaryHover = hslToHex(h, clamp(sat, 22, 92), 62);
    const accent = hslToHex(h, clamp(sat, 24, 92), 64);
    const accentText = hslToHex(h, clamp(sat, 22, 90), 84);
    return {
      '--bg': hslToHex(h, clamp(Math.round(sat * 0.56), 10, 50), 7),
      '--shell': hslToRgba(h, clamp(Math.round(sat * 0.50), 10, 44), 11, 0.62),
      '--topbar-bg': hslToRgba(h, clamp(Math.round(sat * 0.50), 10, 44), 11, 0.66),
      '--surface': hslToRgba(h, clamp(Math.round(sat * 0.46), 10, 42), 14, 0.44),
      '--surface-2': hslToRgba(h, clamp(Math.round(sat * 0.44), 10, 40), 18, 0.54),
      '--surface-solid': hslToRgba(h, clamp(Math.round(sat * 0.48), 10, 42), 12, 0.96),
      '--surface-hover': hslToRgba(h, clamp(Math.round(sat * 0.44), 10, 42), 23, 0.64),
      '--control': hslToRgba(h, clamp(Math.round(sat * 0.42), 10, 40), 20, 0.58),
      '--control-hover': hslToRgba(h, clamp(Math.round(sat * 0.44), 10, 42), 28, 0.74),
      '--switch-track': hslToRgba(h, clamp(Math.round(sat * 0.52), 10, 44), 9, 0.74),
      '--glass-border': hslToRgba(h, clamp(sat, 16, 86), 82, 0.20),
      '--glass-specular': `inset 0 1px 0 ${hslToRgba(h, clamp(sat, 16, 86), 84, 0.20)}`,
      '--frost-corner': hslToRgba(h, clamp(sat, 18, 90), 62, 0.16),
      '--frost-rim-mid': hslToRgba(h, clamp(sat, 18, 86), 72, 0.45),
      '--grid-line': hslToRgba(h, clamp(sat, 18, 88), 64, 0.085),
      '--aurora-1': hslToRgba(h, clamp(sat, 20, 90), 54, 0.28),
      '--aurora-2': hslToRgba((h + 22) % 360, clamp(sat, 18, 86), 52, 0.22),
      '--aurora-3': hslToRgba((h + 340) % 360, clamp(sat, 18, 82), 50, 0.18),
      '--line': hslToRgba(h, clamp(sat, 18, 84), 72, 0.18),
      '--line-strong': hslToRgba(h, clamp(sat, 18, 84), 72, 0.32),
      '--text': hslToHex(h, clamp(Math.round(sat * 0.35), 8, 40), 96),
      '--text-2': hslToHex(h, clamp(Math.round(sat * 0.72), 12, 82), 86),
      '--muted': hslToHex(h, clamp(Math.round(sat * 0.42), 10, 46), 68),
      '--primary-bg': primaryBg,
      '--primary-hover': primaryHover,
      '--primary-ink': contrastInk(primaryBg),
      '--ws-accent': accent,
      '--ws-accent-text': accentText,
      '--ws-accent-soft': hslToRgba(h, clamp(sat, 22, 86), 50, 0.24),
      '--ws-accent-line': hslToRgba(h, clamp(sat, 24, 90), 64, 0.56),
      '--mascot-screen-bg': `radial-gradient(circle at 50% 35%, ${hslToRgba(h, clamp(Math.round(sat * 0.52), 12, 46), 24, 0.80)} 0%, ${hslToRgba(h, clamp(Math.round(sat * 0.48), 10, 44), 15, 0.76)} 68%, ${hslToRgba(h, clamp(Math.round(sat * 0.54), 10, 46), 9, 0.84)} 100%)`,
      '--mascot-screen-grid': hslToRgba(h, clamp(sat, 18, 88), 64, 0.10),
      '--mascot-bezel': hslToRgba(h, clamp(Math.round(sat * 0.46), 10, 42), 18, 0.74),
      '--mascot-bezel-bar': hslToRgba(h, clamp(Math.round(sat * 0.52), 10, 44), 10, 0.82),
    };
  }

  const primaryBg = hslToHex(h, clamp(sat, 20, 86), 36);
  const primaryHover = hslToHex(h, clamp(sat, 20, 88), 29);
  const accent = hslToHex(h, clamp(sat, 22, 88), 46);
  const accentText = hslToHex(h, clamp(sat, 22, 86), 28);
  return {
    '--bg': hslToHex(h, clamp(Math.round(sat * 0.85), 14, 86), 95),
    '--shell': hslToRgba(h, clamp(Math.round(sat * 0.78), 14, 80), 94, 0.62),
    '--topbar-bg': hslToRgba(h, clamp(Math.round(sat * 0.75), 14, 78), 98, 0.64),
    '--surface': 'rgba(255, 255, 255, 0.44)',
    '--surface-2': hslToRgba(h, clamp(softSat, 12, 62), 97, 0.56),
    '--surface-solid': 'rgba(255, 255, 255, 0.96)',
    '--surface-hover': hslToRgba(h, clamp(Math.round(sat * 0.82), 14, 84), 91, 0.64),
    '--control': hslToRgba(h, clamp(Math.round(sat * 0.78), 14, 80), 90, 0.62),
    '--control-hover': hslToRgba(h, clamp(Math.round(sat * 0.80), 14, 82), 84, 0.78),
    '--switch-track': hslToRgba(h, clamp(Math.round(sat * 0.65), 14, 70), 89, 0.72),
    '--glass-border': 'rgba(255, 255, 255, 0.66)',
    '--glass-specular': 'inset 0 1px 0 rgba(255, 255, 255, 0.90)',
    '--frost-corner': hslToRgba(h, clamp(sat, 18, 86), 78, 0.30),
    '--frost-rim-mid': hslToRgba(h, clamp(sat, 18, 86), 68, 0.72),
    '--grid-line': hslToRgba(h, clamp(sat, 18, 82), 42, 0.085),
    '--aurora-1': hslToRgba(h, clamp(sat, 20, 90), 66, 0.30),
    '--aurora-2': hslToRgba((h + 22) % 360, clamp(sat, 18, 86), 70, 0.24),
    '--aurora-3': hslToRgba((h + 340) % 360, clamp(sat, 18, 82), 68, 0.18),
    '--line': hslToRgba(h, clamp(sat, 18, 82), 40, 0.18),
    '--line-strong': hslToRgba(h, clamp(sat, 18, 82), 38, 0.32),
    '--text': hslToHex(h, clamp(Math.round(sat * 0.72), 14, 68), 16),
    '--text-2': hslToHex(h, clamp(Math.round(sat * 0.68), 14, 64), 26),
    '--muted': hslToHex(h, clamp(Math.round(sat * 0.42), 12, 42), 42),
    '--primary-bg': primaryBg,
    '--primary-hover': primaryHover,
    '--primary-ink': contrastInk(primaryBg),
    '--ws-accent': accent,
    '--ws-accent-text': accentText,
    '--ws-accent-soft': hslToRgba(h, clamp(Math.round(sat * 0.85), 16, 88), 91, 0.90),
    '--ws-accent-line': hslToRgba(h, clamp(sat, 20, 86), 46, 0.48),
    '--mascot-screen-bg': `radial-gradient(circle at 50% 35%, rgba(255, 255, 255, 0.84) 0%, ${hslToRgba(h, clamp(Math.round(sat * 0.80), 14, 82), 92, 0.74)} 70%, ${hslToRgba(h, clamp(Math.round(sat * 0.82), 14, 84), 86, 0.72)} 100%)`,
    '--mascot-screen-grid': hslToRgba(h, clamp(sat, 18, 82), 42, 0.09),
    '--mascot-bezel': hslToRgba(h, clamp(Math.round(sat * 0.75), 14, 78), 91, 0.68),
    '--mascot-bezel-bar': 'rgba(255, 255, 255, 0.76)',
  };
}

function sanitizeConfig(raw: unknown, fallback: WorkspaceAppearanceConfig): WorkspaceAppearanceConfig {
  if (!raw || typeof raw !== 'object') return { ...fallback };
  const obj = raw as Record<string, unknown>;
  const accentHex = typeof obj.accentHex === 'string' ? normalizeHex(obj.accentHex) : null;
  const effect =
    typeof obj.effect === 'string' && VALID_EFFECTS.has(obj.effect)
      ? (obj.effect as WorkspaceEffectKey)
      : fallback.effect;
  return { accentHex, effect };
}

function cloneDefaultMap(): WorkspaceAppearanceMap {
  return {
    asoc: { ...DEFAULT_WORKSPACE_APPEARANCE.asoc },
    soc: { ...DEFAULT_WORKSPACE_APPEARANCE.soc },
    poc: { ...DEFAULT_WORKSPACE_APPEARANCE.poc },
  };
}

function readStoredMapForUser(userId: string): WorkspaceAppearanceMap {
  try {
    const raw = localStorage.getItem(storageKeyForUser(userId));
    if (!raw) return cloneDefaultMap();
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return {
      asoc: sanitizeConfig(parsed?.asoc, DEFAULT_WORKSPACE_APPEARANCE.asoc),
      soc: sanitizeConfig(parsed?.soc, DEFAULT_WORKSPACE_APPEARANCE.soc),
      poc: sanitizeConfig(parsed?.poc, DEFAULT_WORKSPACE_APPEARANCE.poc),
    };
  } catch {
    return cloneDefaultMap();
  }
}

let activeUserId: string | null = null;
let currentMap: WorkspaceAppearanceMap = cloneDefaultMap();
const listeners = new Set<() => void>();
const mutationListeners = new Set<(userId: string, map: WorkspaceAppearanceMap) => void>();
let storageListenerBound = false;

function notify() {
  listeners.forEach((l) => l());
}

function notifyMutation(userId: string, map: WorkspaceAppearanceMap) {
  mutationListeners.forEach((l) => l(userId, map));
}

function bindStorageListener() {
  if (storageListenerBound || typeof window === 'undefined') return;
  storageListenerBound = true;
  window.addEventListener('storage', (ev) => {
    if (activeUserId && ev.key === storageKeyForUser(activeUserId)) {
      currentMap = readStoredMapForUser(activeUserId);
      notify();
    }
  });
}

function writeLocalOnly(userId: string, next: WorkspaceAppearanceMap) {
  try {
    localStorage.setItem(storageKeyForUser(userId), JSON.stringify(next));
  } catch {
    // ignore storage restriction
  }
}

function persistForActiveUser(next: WorkspaceAppearanceMap) {
  if (!activeUserId) return;
  const uid = activeUserId;
  currentMap = next;
  writeLocalOnly(uid, next);
  notify();
  notifyMutation(uid, next);
}

function subscribe(listener: () => void): () => void {
  bindStorageListener();
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): WorkspaceAppearanceMap {
  return currentMap;
}

export function subscribeUserAppearanceMutation(
  listener: (userId: string, map: WorkspaceAppearanceMap) => void,
): () => void {
  mutationListeners.add(listener);
  return () => {
    mutationListeners.delete(listener);
  };
}

export function setActiveAppearanceUser(userId: string | null): void {
  const norm = userId && userId.trim() ? userId.trim() : null;
  if (norm === activeUserId) return;
  activeUserId = norm;
  currentMap = norm && typeof window !== 'undefined' ? readStoredMapForUser(norm) : cloneDefaultMap();
  notify();
}

export function hydrateWorkspaceAppearanceFromServer(userId: string, rawWorkspaceThemes: unknown): void {
  const norm = userId && userId.trim() ? userId.trim() : null;
  if (!norm || activeUserId !== norm) return;
  if (!rawWorkspaceThemes || typeof rawWorkspaceThemes !== 'object' || Array.isArray(rawWorkspaceThemes)) {
    return;
  }
  const obj = rawWorkspaceThemes as Record<string, unknown>;
  const hydrated: WorkspaceAppearanceMap = {
    asoc: sanitizeConfig(obj.asoc, DEFAULT_WORKSPACE_APPEARANCE.asoc),
    soc: sanitizeConfig(obj.soc, DEFAULT_WORKSPACE_APPEARANCE.soc),
    poc: sanitizeConfig(obj.poc, DEFAULT_WORKSPACE_APPEARANCE.poc),
  };
  currentMap = hydrated;
  writeLocalOnly(norm, hydrated);
  notify();
}

export function getActiveWorkspaceAppearance(): WorkspaceAppearanceMap {
  return currentMap;
}

export function useWorkspaceAppearance(): WorkspaceAppearanceMap {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function setWorkspaceAppearance(ws: WorkspaceThemeKey, patch: Partial<WorkspaceAppearanceConfig>): void {
  if (!activeUserId) return;
  const prev = currentMap[ws];
  const nextAccent =
    patch.accentHex === undefined
      ? prev.accentHex
      : patch.accentHex === null
        ? null
        : normalizeHex(patch.accentHex);
  const nextEffect =
    patch.effect && VALID_EFFECTS.has(patch.effect) ? patch.effect : prev.effect;

  persistForActiveUser({
    ...currentMap,
    [ws]: {
      accentHex: nextAccent,
      effect: nextEffect,
    },
  });
}

export function resetWorkspaceAppearance(ws?: WorkspaceThemeKey): void {
  if (!activeUserId) return;
  if (!ws) {
    persistForActiveUser(cloneDefaultMap());
    return;
  }
  persistForActiveUser({
    ...currentMap,
    [ws]: { ...DEFAULT_WORKSPACE_APPEARANCE[ws] },
  });
}

export function applyWorkspaceAppearanceToDOM(
  ws: WorkspaceThemeKey,
  isDark: boolean,
  map: WorkspaceAppearanceMap,
): void {
  const root = document.documentElement;
  const cfg = map[ws] ?? DEFAULT_WORKSPACE_APPEARANCE[ws];
  root.dataset.wsEffect = cfg.effect;
  root.dataset.wsAccent = cfg.accentHex ?? '';

  if (!cfg.accentHex) {
    for (const v of OVERRIDABLE_THEME_VARS) {
      root.style.removeProperty(v);
    }
    return;
  }

  const vars = computeWorkspaceCssVars(cfg.accentHex, isDark);
  for (const [k, v] of Object.entries(vars)) {
    root.style.setProperty(k, v);
  }
}
