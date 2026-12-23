import { lazy, Suspense, useEffect, useState } from 'react';
import type { HealthzStats } from '../../lib/api';
import { useI18n } from '../../lib/i18n';
import { MecopteraFallbackSvg } from './MecopteraFallbackSvg';

const Mecoptera3DStage = lazy(() =>
  import('./Mecoptera3DStage').then((m) => ({ default: m.Mecoptera3DStage })),
);

function useIsDesktopLg(): boolean {
  const [isDesktop, setIsDesktop] = useState<boolean>(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return true;
    return window.matchMedia('(min-width: 1024px)').matches;
  });

  useEffect(() => {
    const mql = window.matchMedia?.('(min-width: 1024px)');
    if (!mql) return;
    const onChange = (ev: MediaQueryListEvent) => setIsDesktop(ev.matches);
    setIsDesktop(mql.matches);
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }, []);

  return isDesktop;
}

interface MecopteraHeroStageProps {
  theme: 'light' | 'dark';
  reducedMotion: boolean;
  isOnline: boolean;
  stats?: HealthzStats;
  isUserTyping: () => boolean;
}

export function MecopteraHeroStage({
  theme,
  reducedMotion,
  isOnline,
  stats,
  isUserTyping,
}: MecopteraHeroStageProps) {
  const { tx } = useI18n();
  const isDesktop = useIsDesktopLg();
  const [webglFailed, setWebglFailed] = useState(false);

  const workspaces = stats?.workspaces ?? 3;
  const pipelineStages = stats?.pipelineStages ?? 9;
  const aiStages = stats?.aiStages ?? 3;
  const activeGpus = stats?.activeGpuHosts;

  return (
    <section className="lg:col-span-7 relative overflow-hidden order-2 lg:order-1 min-h-[360px] sm:min-h-[420px] lg:min-h-dvh flex flex-col justify-between p-6 sm:p-8 lg:p-10 bg-[var(--bg)]">
      {/* Subtle Glacier Sky atmospheric backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            'radial-gradient(620px 460px at 50% 48%, var(--aurora-1), transparent 70%), radial-gradient(480px 320px at 15% 85%, var(--aurora-2), transparent 72%), linear-gradient(to right, var(--grid-line) 1px, transparent 1px), linear-gradient(to bottom, var(--grid-line) 1px, transparent 1px)',
          backgroundSize: '100% 100%, 100% 100%, 32px 32px, 32px 32px',
        }}
      />

      {/* Top Telemetry Strip (real non-sensitive structural stats only) */}
      <header className="relative z-10 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-[11px] font-mono-tabular tracking-[0.12em] uppercase text-[var(--muted)] pointer-events-none">
        <div className="inline-flex items-center gap-2 text-[var(--text-2)] font-semibold">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              isOnline ? 'bg-[var(--ws-accent)]' : 'bg-[var(--rose)]'
            }`}
          />
          <span>MECOPTERA // SOC ORCHESTRATION CORE</span>
        </div>

        <div className="flex flex-wrap items-center gap-2 tabular-nums">
          <span>{workspaces} {tx('WORKSPACE', 'WORKSPACES')}</span>
          <span aria-hidden="true">·</span>
          <span>{pipelineStages} {tx('TAHAP', 'STAGES')}</span>
          <span aria-hidden="true">·</span>
          <span>{aiStages} AI</span>
          {typeof activeGpus === 'number' && activeGpus > 0 && (
            <>
              <span aria-hidden="true">·</span>
              <span>{activeGpus} GPU</span>
            </>
          )}
        </div>
      </header>

      {/* Center Interactive Stage (Desktop: 3D Three.js, Mobile/Fallback: crisp 2D SVG) */}
      {isDesktop && !webglFailed ? (
        <Suspense
          fallback={
            <div className="relative z-10 flex-1 flex items-center justify-center py-6 pointer-events-none">
              <MecopteraFallbackSvg />
            </div>
          }
        >
          <Mecoptera3DStage
            theme={theme}
            reducedMotion={reducedMotion}
            isUserTyping={isUserTyping}
            onWebGLUnavailable={() => setWebglFailed(true)}
          />
        </Suspense>
      ) : (
        <div className="relative z-10 flex-1 flex items-center justify-center py-6">
          <MecopteraFallbackSvg />
        </div>
      )}

      {/* Bottom Editorial Headline */}
      <footer className="relative z-10 max-w-lg space-y-2 pointer-events-none">
        <p className="text-[11px] font-mono-tabular font-semibold tracking-[0.14em] uppercase text-[var(--ws-accent-text)]">
          {tx('ARSITEKTUR SOC OTONOM', 'AUTONOMOUS SOC ARCHITECTURE')}
        </p>
        <h2 className="font-display text-2xl sm:text-[28px] lg:text-[32px] font-semibold tracking-tight leading-[1.2] text-[var(--text)]">
          {tx(
            'Triase presisi untuk telemetri Wazuh, sintesis AI 3-tahap, dan orkestrasi DFIR-IRIS.',
            'Precision triage across Wazuh telemetry, 3-stage AI synthesis, and DFIR-IRIS orchestration.',
          )}
        </h2>
      </footer>
    </section>
  );
}
