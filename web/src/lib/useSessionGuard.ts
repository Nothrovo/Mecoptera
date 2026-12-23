import { useEffect, useRef } from 'react';
import {
  APIError,
  DEFAULT_SESSION_EXPIRED_MSG,
  SESSION_EXPIRED_EVENT,
  getAuthMe,
  type AuthSessionInfo,
} from './api';

interface UseSessionGuardOptions {
  enabled: boolean;
  session?: AuthSessionInfo | null;
  onExpired: (message: string) => void;
}

/**
 * Monitors server-enforced session expiry (8h max or 30m idle when keepSession is false).
 * Uses passive checks (`?passive=1`) so idle validation never resets the server's last_seen_at timer.
 */
export function useSessionGuard({ enabled, session, onExpired }: UseSessionGuardOptions) {
  const onExpiredRef = useRef(onExpired);
  onExpiredRef.current = onExpired;

  const lastActivityRef = useRef<number>(Date.now());
  const firedRef = useRef<boolean>(false);
  const checkingRef = useRef<boolean>(false);

  useEffect(() => {
    if (!enabled) {
      firedRef.current = false;
      checkingRef.current = false;
      return;
    }

    lastActivityRef.current = Date.now();
    firedRef.current = false;

    const triggerExpired = (msg?: string) => {
      if (firedRef.current) return;
      firedRef.current = true;
      onExpiredRef.current(msg || DEFAULT_SESSION_EXPIRED_MSG);
    };

    const onGlobalExpired = (ev: Event) => {
      const detail = (ev as CustomEvent<{ message?: string }>).detail;
      triggerExpired(detail?.message || DEFAULT_SESSION_EXPIRED_MSG);
    };
    window.addEventListener(SESSION_EXPIRED_EVENT, onGlobalExpired);

    const recordActivity = () => {
      const now = Date.now();
      if (now - lastActivityRef.current >= 2000) {
        lastActivityRef.current = now;
      }
    };

    const activityEvents = ['pointerdown', 'keydown', 'scroll', 'touchstart'] as const;
    for (const evt of activityEvents) {
      window.addEventListener(evt, recordActivity, { passive: true });
    }

    const verifyWithServer = async () => {
      if (firedRef.current || checkingRef.current) return;
      checkingRef.current = true;
      try {
        await getAuthMe({ passive: true });
      } catch (err) {
        if (err instanceof APIError && err.status === 401) {
          triggerExpired(err.message || DEFAULT_SESSION_EXPIRED_MSG);
        }
      } finally {
        checkingRef.current = false;
      }
    };

    const checkThresholds = () => {
      if (firedRef.current || !session) return;
      const now = Date.now();
      const expiresMs = session.expiresAt ? Date.parse(session.expiresAt) : Number.NaN;
      if (Number.isFinite(expiresMs) && now >= expiresMs) {
        void verifyWithServer();
        return;
      }
      if (!session.keepSession) {
        const idleLimitMs = Math.max(session.idleTimeoutSec || 1800, 60) * 1000;
        if (now - lastActivityRef.current >= idleLimitMs) {
          void verifyWithServer();
        }
      }
    };

    const intervalId = window.setInterval(checkThresholds, 15_000);
    const onVisibility = () => {
      if (!document.hidden) {
        checkThresholds();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      window.removeEventListener(SESSION_EXPIRED_EVENT, onGlobalExpired);
      for (const evt of activityEvents) {
        window.removeEventListener(evt, recordActivity);
      }
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [enabled, session]);
}
