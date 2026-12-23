import { useCallback, useEffect, useRef, useState } from 'react';
import type { AuthUser, HealthzStats } from '../../lib/api';
import { LoginFormPanel } from './LoginFormPanel';
import { MecopteraHeroStage } from './MecopteraHeroStage';

export interface LoginHealthStatus {
  status: 'checking' | 'online' | 'offline';
  sandboxMode: boolean;
  stats?: HealthzStats;
}

const TYPING_DEFERRAL_MS = 5000;

function readReducedMotionPref(): boolean {
  if (typeof window === 'undefined') return false;
  const osReduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
  const appReduced = document.documentElement.dataset.reducedEffects === '1';
  return osReduced || appReduced;
}

export function LoginView({
  onSuccess,
  theme = 'dark',
  onToggleTheme,
  healthStatus,
  sessionNotice,
  onDismissSessionNotice,
}: {
  onSuccess: (user: AuthUser) => void;
  theme?: 'light' | 'dark';
  onToggleTheme?: () => void;
  healthStatus?: LoginHealthStatus;
  sessionNotice?: string | null;
  onDismissSessionNotice?: () => void;
}) {
  const lastTypedAtRef = useRef<number>(0);
  const [reducedMotion, setReducedMotion] = useState<boolean>(readReducedMotionPref);

  useEffect(() => {
    const mql = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    const sync = () => setReducedMotion(readReducedMotionPref());
    mql?.addEventListener('change', sync);
    const mo = new MutationObserver(sync);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-reduced-effects'] });
    return () => {
      mql?.removeEventListener('change', sync);
      mo.disconnect();
    };
  }, []);

  const handleTypingActivity = useCallback(() => {
    lastTypedAtRef.current = Date.now();
  }, []);

  const isUserTyping = useCallback(
    () => Date.now() - lastTypedAtRef.current < TYPING_DEFERRAL_MS,
    [],
  );

  return (
    <main className="min-h-dvh w-full flex flex-col lg:grid lg:grid-cols-12 bg-[var(--bg)] text-[var(--text)] overflow-x-clip">
      <MecopteraHeroStage
        theme={theme}
        reducedMotion={reducedMotion}
        isOnline={healthStatus?.status !== 'offline'}
        stats={healthStatus?.stats}
        isUserTyping={isUserTyping}
      />

      <LoginFormPanel
        onSuccess={onSuccess}
        theme={theme}
        onToggleTheme={onToggleTheme}
        healthStatus={healthStatus}
        sessionNotice={sessionNotice}
        onDismissSessionNotice={onDismissSessionNotice}
        onTypingActivity={handleTypingActivity}
      />
    </main>
  );
}
