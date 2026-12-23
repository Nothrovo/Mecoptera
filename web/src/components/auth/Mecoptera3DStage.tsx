import { Pause, Play } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../lib/i18n';
import { Mecoptera3DController } from './scene/Mecoptera3DController';
import type { SceneTheme } from './scene/mecopteraModel';

interface Mecoptera3DStageProps {
  theme: SceneTheme;
  reducedMotion: boolean;
  isUserTyping: () => boolean;
  onWebGLUnavailable: () => void;
}

export function Mecoptera3DStage({
  theme,
  reducedMotion,
  isUserTyping,
  onWebGLUnavailable,
}: Mecoptera3DStageProps) {
  const { tx } = useI18n();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const controllerRef = useRef<Mecoptera3DController | null>(null);
  const isUserTypingRef = useRef(isUserTyping);
  isUserTypingRef.current = isUserTyping;
  const onUnavailableRef = useRef(onWebGLUnavailable);
  onUnavailableRef.current = onWebGLUnavailable;

  const [orbitPaused, setOrbitPaused] = useState(false);
  const [isFlying, setIsFlying] = useState(false);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    let ctrl: Mecoptera3DController | null = null;
    try {
      ctrl = new Mecoptera3DController({
        container: el,
        theme,
        reducedMotion,
        isUserTyping: () => isUserTypingRef.current(),
        onFlyingChange: setIsFlying,
        onContextLost: () => onUnavailableRef.current(),
      });
      controllerRef.current = ctrl;
    } catch {
      onUnavailableRef.current();
      return;
    }

    return () => {
      ctrl?.dispose();
      controllerRef.current = null;
    };
    // Initialize controller once per mount; live updates handled in dedicated effects below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    controllerRef.current?.setTheme(theme);
  }, [theme]);

  useEffect(() => {
    controllerRef.current?.setReducedMotion(reducedMotion);
  }, [reducedMotion]);

  useEffect(() => {
    controllerRef.current?.setOrbitPaused(orbitPaused);
  }, [orbitPaused]);

  return (
    <div className="absolute inset-0 overflow-hidden">
      <div
        ref={containerRef}
        className="w-full h-full touch-none select-none"
        role="img"
        aria-label={tx(
          'Model 3D interaktif Mecoptera (lalat kalajengking) yang hinggap di ranting geometris. Seret untuk memutar kamera, klik lalat untuk melihat animasi lepas landas.',
          'Interactive 3D Mecoptera (scorpionfly) perched on a geometric twig. Drag to orbit the camera, click the fly to trigger takeoff.',
        )}
      />

      {/* Minimal Bottom-Right Orbit Control Stack (generous clearance from bottom-left headline) */}
      {!reducedMotion && (
        <div className="absolute bottom-6 right-6 hidden lg:flex flex-col items-end gap-1.5 z-20">
          <button
            type="button"
            aria-pressed={orbitPaused}
            onClick={() => setOrbitPaused((prev) => !prev)}
            className="h-[34px] px-3 inline-flex items-center gap-1.5 rounded-full border border-[var(--line-strong)] bg-[var(--surface-solid)]/85 backdrop-blur-sm hover:bg-[var(--surface-hover)] text-[11px] font-mono-tabular font-semibold text-[var(--text-2)] transition-colors shadow-xs"
            title={
              orbitPaused
                ? tx('Lanjutkan rotasi kamera 360°', 'Resume 360° camera orbit')
                : tx('Hentikan rotasi kamera', 'Pause camera orbit')
            }
          >
            {orbitPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            <span>{orbitPaused ? tx('Putar Orbit', 'Play Orbit') : tx('Jeda Orbit', 'Pause Orbit')}</span>
          </button>
          <span className="hidden xl:inline-flex items-center px-2.5 py-1 rounded-full border border-[var(--line)] bg-[var(--surface-2)]/75 backdrop-blur-sm text-[11px] font-mono-tabular text-[var(--muted)]">
            {isFlying
              ? tx('Sedang terbang...', 'In flight...')
              : tx('Seret untuk orbit · Klik Mecoptera', 'Drag to orbit · Click Mecoptera')}
          </span>
        </div>
      )}
    </div>
  );
}
