import { Ban, Check, Flame, Palette, RotateCcw, Snowflake, Sparkles, Star } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import {
  COLOR_PALETTE_PRESETS,
  DEFAULT_WORKSPACE_ACCENT_HEX,
  DEFAULT_WORKSPACE_APPEARANCE,
  WORKSPACE_EFFECT_OPTIONS,
  computeWorkspaceCssVars,
  hexToHsl,
  hslToHex,
  normalizeHex,
  resetWorkspaceAppearance,
  setWorkspaceAppearance,
  useWorkspaceAppearance,
  type WorkspaceEffectKey,
  type WorkspaceThemeKey,
} from '../../lib/workspaceTheme';
import { SectionCard } from '../ui/Primitives';

const WS_LABELS: Record<WorkspaceThemeKey, { title: string; subtitle: string }> = {
  asoc: { title: 'ASOC', subtitle: 'Default: Glacier Sky + Salju' },
  soc: { title: 'SOC', subtitle: 'Default: Indigo Matsuri + Kembang Api' },
  poc: { title: 'POC', subtitle: 'Default: Honey Amber + Kunang-kunang' },
};

const EFFECT_ICONS: Record<WorkspaceEffectKey, typeof Snowflake> = {
  snow: Snowflake,
  fireworks: Sparkles,
  fireflies: Flame,
  comet: Star,
  none: Ban,
};

export function WorkspaceAppearancePanel({
  activeWorkspace,
  isDark,
  reducedEffects,
  onToggleReducedEffects,
  onSwitchWorkspace,
  onToast,
}: {
  activeWorkspace: WorkspaceThemeKey;
  isDark: boolean;
  reducedEffects: boolean;
  onToggleReducedEffects: () => void;
  onSwitchWorkspace: (ws: WorkspaceThemeKey) => void;
  onToast: (tone: 'success' | 'error' | 'info', text: string) => void;
}) {
  const appearance = useWorkspaceAppearance();
  const [targetWs, setTargetWs] = useState<WorkspaceThemeKey>(activeWorkspace);
  const [livePreview, setLivePreview] = useState(true);

  useEffect(() => {
    setTargetWs(activeWorkspace);
  }, [activeWorkspace]);

  const cfg = appearance[targetWs];
  const effectiveHex = cfg.accentHex ?? DEFAULT_WORKSPACE_ACCENT_HEX[targetWs];
  const hsl = useMemo(() => hexToHsl(effectiveHex), [effectiveHex]);
  const [hexDraft, setHexDraft] = useState(effectiveHex);

  useEffect(() => {
    setHexDraft(effectiveHex);
  }, [effectiveHex]);

  const previewVars = useMemo(
    () => computeWorkspaceCssVars(effectiveHex, isDark),
    [effectiveHex, isDark],
  );

  const handleSelectWorkspace = (ws: WorkspaceThemeKey) => {
    setTargetWs(ws);
    if (livePreview && ws !== activeWorkspace) {
      onSwitchWorkspace(ws);
    }
  };

  const applyCustomHex = (hex: string) => {
    const norm = normalizeHex(hex);
    if (!norm) return;
    setWorkspaceAppearance(targetWs, { accentHex: norm });
    if (livePreview && targetWs !== activeWorkspace) {
      onSwitchWorkspace(targetWs);
    }
  };

  const handleHueChange = (nextHue: number) => {
    const nextHex = hslToHex(nextHue, Math.max(15, hsl.s), isDark ? 56 : 48);
    setHexDraft(nextHex);
    setWorkspaceAppearance(targetWs, { accentHex: nextHex });
  };

  const handleSatChange = (nextSat: number) => {
    const nextHex = hslToHex(hsl.h, nextSat, isDark ? 56 : 48);
    setHexDraft(nextHex);
    setWorkspaceAppearance(targetWs, { accentHex: nextHex });
  };

  const handleHexInput = (raw: string) => {
    setHexDraft(raw);
    const norm = normalizeHex(raw);
    if (norm) {
      setWorkspaceAppearance(targetWs, { accentHex: norm });
    }
  };

  const handleEffectChange = (effect: WorkspaceEffectKey) => {
    setWorkspaceAppearance(targetWs, { effect });
    if (livePreview && targetWs !== activeWorkspace) {
      onSwitchWorkspace(targetWs);
    }
  };

  const handleResetOne = () => {
    resetWorkspaceAppearance(targetWs);
    onToast('success', `Tema ${targetWs.toUpperCase()} dikembalikan ke default`);
  };

  const handleResetAll = () => {
    resetWorkspaceAppearance();
    onToast('success', 'Tema ASOC, SOC, dan POC dikembalikan ke default');
  };

  const isDefault =
    cfg.accentHex === null && cfg.effect === DEFAULT_WORKSPACE_APPEARANCE[targetWs].effect;
  const activeEffectMeta =
    WORKSPACE_EFFECT_OPTIONS.find((o) => o.key === cfg.effect) ?? WORKSPACE_EFFECT_OPTIONS[0];
  const PreviewEffectIcon = EFFECT_ICONS[cfg.effect];

  return (
    <div className="space-y-4">
      <SectionCard
        title="Tampilan & Tema Workspace"
        action={
          <label className="inline-flex items-center gap-2 text-xs text-[var(--text-2)] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={livePreview}
              onChange={(e) => setLivePreview(e.target.checked)}
              className="rounded border-[var(--line-strong)]"
            />
            <span>Live preview (otomatis pindah workspace)</span>
          </label>
        }
      >
        <div className="space-y-5">
          {/* Workspace Target Selector */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            {(['asoc', 'soc', 'poc'] as const).map((ws) => {
              const selected = targetWs === ws;
              const wsCfg = appearance[ws];
              const wsHex = wsCfg.accentHex ?? DEFAULT_WORKSPACE_ACCENT_HEX[ws];
              const wsEff = WORKSPACE_EFFECT_OPTIONS.find((e) => e.key === wsCfg.effect);
              return (
                <button
                  key={ws}
                  type="button"
                  onClick={() => handleSelectWorkspace(ws)}
                  className={`text-left p-3 rounded-xl border transition-colors ${
                    selected
                      ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)] shadow-xs'
                      : 'bg-[var(--surface-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2">
                      <span
                        className="w-3 h-3 rounded-full border border-white/60 shadow-xs shrink-0"
                        style={{ backgroundColor: wsHex }}
                      />
                      <span className="text-xs font-bold tracking-wide text-[var(--text)]">
                        {WS_LABELS[ws].title}
                      </span>
                    </span>
                    <span className="text-[10px] font-mono-tabular px-1.5 py-0.5 rounded bg-[var(--control)] text-[var(--text-2)]">
                      {wsCfg.accentHex ? 'Custom' : 'Default'}
                    </span>
                  </div>
                  <div className="text-[11px] text-[var(--muted)] mt-1.5 truncate">
                    Efek: {wsEff?.label ?? wsCfg.effect}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Live Preview Strip */}
          <div
            className="rounded-xl border p-4 transition-colors"
            style={{
              backgroundColor: previewVars['--bg'],
              backgroundImage: `radial-gradient(320px 140px at 12% 20%, ${previewVars['--aurora-1']}, transparent 72%), radial-gradient(280px 140px at 88% 80%, ${previewVars['--aurora-2']}, transparent 72%)`,
              borderColor: previewVars['--line-strong'],
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="text-xs font-bold" style={{ color: previewVars['--text'] }}>
                  Pratinjau {targetWs.toUpperCase()} ({isDark ? 'Mode Gelap' : 'Mode Terang'})
                </div>
                <div className="text-[11px]" style={{ color: previewVars['--muted'] }}>
                  {WS_LABELS[targetWs].subtitle} · Khusus akun Anda
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-semibold"
                  style={{
                    backgroundColor: previewVars['--ws-accent-soft'],
                    borderColor: previewVars['--ws-accent-line'],
                    color: previewVars['--ws-accent-text'],
                  }}
                >
                  <PreviewEffectIcon className="w-3.5 h-3.5" />
                  {activeEffectMeta.label}
                </span>
                <span
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-[11px] font-semibold font-mono-tabular"
                  style={{
                    backgroundColor: previewVars['--primary-bg'],
                    color: previewVars['--primary-ink'],
                  }}
                >
                  <Palette className="w-3.5 h-3.5" />
                  {effectiveHex.toUpperCase()}
                </span>
              </div>
            </div>
          </div>

          {/* Color Palette Presets */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--muted)]">
                Palet Warna ({targetWs.toUpperCase()})
              </h3>
              <button
                type="button"
                onClick={() => setWorkspaceAppearance(targetWs, { accentHex: null })}
                disabled={cfg.accentHex === null}
                className="px-2.5 py-1 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold text-[var(--text)] disabled:opacity-45 disabled:cursor-not-allowed"
              >
                Default Bawaan
              </button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-2">
              {COLOR_PALETTE_PRESETS.map((preset) => {
                const active = (cfg.accentHex ?? '').toLowerCase() === preset.hex.toLowerCase();
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyCustomHex(preset.hex)}
                    className={`flex items-center gap-2 px-2.5 py-2 rounded-lg border text-left transition-colors ${
                      active
                        ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)] text-[var(--ws-accent-text)]'
                        : 'bg-[var(--surface-2)] border-[var(--line)] hover:bg-[var(--surface-hover)] text-[var(--text)]'
                    }`}
                  >
                    <span
                      className="w-4 h-4 rounded-full border border-white/70 shadow-xs flex items-center justify-center shrink-0"
                      style={{ backgroundColor: preset.hex }}
                    >
                      {active && <Check className="w-2.5 h-2.5 text-white drop-shadow-xs" />}
                    </span>
                    <span className="text-[11px] font-semibold truncate">{preset.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Custom Color Sliders + Hex Picker */}
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-[var(--text)]">Warna Custom (Slider &amp; Hex)</div>
                <div className="text-[11px] text-[var(--muted)]">
                  Geser Hue &amp; Saturation atau pilih warna langsung untuk menyesuaikan seluruh nuansa dashboard.
                </div>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="color"
                  aria-label="Pilih warna custom"
                  value={effectiveHex}
                  onChange={(e) => {
                    setHexDraft(e.target.value);
                    applyCustomHex(e.target.value);
                  }}
                  className="w-9 h-8 rounded-md border border-[var(--line-strong)] bg-transparent cursor-pointer p-0.5"
                />
                <input
                  type="text"
                  aria-label="Kode warna hex"
                  value={hexDraft}
                  onChange={(e) => handleHexInput(e.target.value)}
                  onBlur={() => {
                    if (!normalizeHex(hexDraft)) setHexDraft(effectiveHex);
                  }}
                  placeholder="#0ea5e9"
                  className="w-24 h-8 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-mono-tabular uppercase text-[var(--text)]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <label className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-semibold text-[var(--text-2)]">
                  <span>Hue (Spektrum Warna)</span>
                  <span className="font-mono-tabular">{hsl.h}°</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={360}
                  value={hsl.h}
                  onChange={(e) => handleHueChange(Number(e.target.value))}
                  className="w-full h-3 rounded-full appearance-none cursor-pointer border border-white/40"
                  style={{
                    background:
                      'linear-gradient(90deg, #ef4444 0%, #f59e0b 14%, #eab308 26%, #22c55e 40%, #06b6d4 54%, #3b82f6 68%, #8b5cf6 80%, #ec4899 92%, #ef4444 100%)',
                  }}
                />
              </label>

              <label className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-semibold text-[var(--text-2)]">
                  <span>Saturation (Kepekatan)</span>
                  <span className="font-mono-tabular">{hsl.s}%</span>
                </div>
                <input
                  type="range"
                  min={15}
                  max={95}
                  value={Math.min(95, Math.max(15, hsl.s))}
                  onChange={(e) => handleSatChange(Number(e.target.value))}
                  className="w-full h-3 rounded-full appearance-none cursor-pointer border border-white/40"
                  style={{
                    background: `linear-gradient(90deg, ${hslToHex(hsl.h, 15, isDark ? 56 : 48)}, ${hslToHex(hsl.h, 95, isDark ? 56 : 48)})`,
                  }}
                />
              </label>
            </div>
          </div>

          {/* Background Animation Effect Selector */}
          <div className="space-y-2.5">
            <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--muted)]">
              Efek Animasi Latar ({targetWs.toUpperCase()})
            </h3>
            <label
              className={`flex items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 cursor-pointer select-none transition-colors ${
                reducedEffects
                  ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
                  : 'border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text)]'
              }`}
            >
              <div className="min-w-0">
                <div className="text-xs font-bold">Mode Ringan Global</div>
                <div className={`text-[11px] ${reducedEffects ? 'opacity-90' : 'text-[var(--muted)]'}`}>
                  Matikan semua blur &amp; animasi kanvas di seluruh workspace untuk performa maksimal.
                </div>
              </div>
              <input
                type="checkbox"
                checked={reducedEffects}
                onChange={onToggleReducedEffects}
                className="w-4 h-4 shrink-0 rounded border-[var(--line-strong)]"
              />
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {WORKSPACE_EFFECT_OPTIONS.map((opt) => {
                const Icon = EFFECT_ICONS[opt.key];
                const active = cfg.effect === opt.key;
                const isDefaultEff = opt.key === DEFAULT_WORKSPACE_APPEARANCE[targetWs].effect;
                return (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => handleEffectChange(opt.key)}
                    className={`text-left p-3 rounded-xl border transition-colors flex items-start gap-2.5 ${
                      active
                        ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)]'
                        : 'bg-[var(--surface-2)] border-[var(--line)] hover:bg-[var(--surface-hover)]'
                    }`}
                  >
                    <span
                      className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 border ${
                        active
                          ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)] border-transparent'
                          : 'bg-[var(--control)] text-[var(--text-2)] border-[var(--line)]'
                      }`}
                    >
                      <Icon className="w-4 h-4" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="text-xs font-bold text-[var(--text)]">{opt.label}</span>
                        {opt.isNew && (
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-wider bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]">
                            Baru
                          </span>
                        )}
                        {isDefaultEff && (
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-[var(--control)] text-[var(--muted)]">
                            Default
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-[var(--muted)] mt-0.5 leading-snug">{opt.description}</p>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Footer Reset Actions */}
          <div className="pt-3 border-t border-[var(--line)] flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] text-[var(--muted)]">
              Tersimpan khusus untuk akun Anda (sinkron lintas browser) — tidak memengaruhi user lain.
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isDefault}
                onClick={handleResetOne}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text)] disabled:opacity-45 disabled:cursor-not-allowed"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Reset {targetWs.toUpperCase()}
              </button>
              <button
                type="button"
                onClick={handleResetAll}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] hover:opacity-90 text-xs font-semibold text-[var(--rose)]"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Reset Semua
              </button>
            </div>
          </div>
        </div>
      </SectionCard>
    </div>
  );
}
