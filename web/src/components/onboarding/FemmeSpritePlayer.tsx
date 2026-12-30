import { useEffect, useRef, useState } from 'react';

const FEMME_VERSION = 'v=6';

export const FEMME_SPRITES = {
  // Core & expressive looping idles
  idle_blink: `/mascot/femme/idle_blink.webp?${FEMME_VERSION}`,
  idle_happy: `/mascot/femme/idle_happy.webp?${FEMME_VERSION}`,
  idle_smug: `/mascot/femme/idle_smug.webp?${FEMME_VERSION}`,
  idle_chill: `/mascot/femme/idle_chill.webp?${FEMME_VERSION}`,
  idle_stare: `/mascot/femme/idle_stare.webp?${FEMME_VERSION}`,
  idle_dance: `/mascot/femme/idle_dance.webp?${FEMME_VERSION}`,
  idle_sideeye: `/mascot/femme/idle_sideeye.webp?${FEMME_VERSION}`,
  idle_sleepy: `/mascot/femme/idle_sleepy.webp?${FEMME_VERSION}`,
  idle_blush: `/mascot/femme/idle_blush.webp?${FEMME_VERSION}`,
  idle_curious: `/mascot/femme/idle_curious.webp?${FEMME_VERSION}`,
  idle_pout: `/mascot/femme/idle_pout.webp?${FEMME_VERSION}`,
  idle_bounce: `/mascot/femme/idle_bounce.webp?${FEMME_VERSION}`,
  act_shuffle: `/mascot/femme/act_shuffle.webp?${FEMME_VERSION}`,
  // Anti-snap one-shot actions
  act_bow: `/mascot/femme/act_bow.webp?${FEMME_VERSION}`,
  act_cheers: `/mascot/femme/act_cheers.webp?${FEMME_VERSION}`,
  act_cheers_hype: `/mascot/femme/act_cheers_hype.webp?${FEMME_VERSION}`,
  act_yes: `/mascot/femme/act_yes.webp?${FEMME_VERSION}`,
  act_yes_wink: `/mascot/femme/act_yes_wink.webp?${FEMME_VERSION}`,
  act_win: `/mascot/femme/act_win.webp?${FEMME_VERSION}`,
  act_drink: `/mascot/femme/act_drink.webp?${FEMME_VERSION}`,
  act_drink_uwah: `/mascot/femme/act_drink_uwah.webp?${FEMME_VERSION}`,
  act_drink_ko: `/mascot/femme/act_drink_ko.webp?${FEMME_VERSION}`,
  act_broken: `/mascot/femme/act_broken.webp?${FEMME_VERSION}`,
  act_suggest: `/mascot/femme/act_suggest.webp?${FEMME_VERSION}`,
  act_suggest_smug: `/mascot/femme/act_suggest_smug.webp?${FEMME_VERSION}`,
  act_gasp: `/mascot/femme/act_gasp.webp?${FEMME_VERSION}`,
  act_relief: `/mascot/femme/act_relief.webp?${FEMME_VERSION}`,
  // Interactive poke reactions & mini-gags
  poke_shock: `/mascot/femme/poke_shock.webp?${FEMME_VERSION}`,
  poke_peek: `/mascot/femme/poke_peek.webp?${FEMME_VERSION}`,
  poke_rock: `/mascot/femme/poke_rock.webp?${FEMME_VERSION}`,
  poke_flip_shot: `/mascot/femme/poke_flip_shot.webp?${FEMME_VERSION}`,
  poke_splat: `/mascot/femme/poke_splat.webp?${FEMME_VERSION}`,
} as const;

export type FemmeSpriteKey = keyof typeof FEMME_SPRITES;

interface SpriteMeta {
  durationMs: number;
  oneShot: boolean;
}

const SPRITE_META: Record<FemmeSpriteKey, SpriteMeta> = {
  idle_blink: { durationMs: 1980, oneShot: false },
  idle_happy: { durationMs: 1980, oneShot: false },
  idle_smug: { durationMs: 1980, oneShot: false },
  idle_chill: { durationMs: 1980, oneShot: false },
  idle_stare: { durationMs: 1980, oneShot: false },
  idle_dance: { durationMs: 497, oneShot: false },
  idle_sideeye: { durationMs: 2010, oneShot: false },
  idle_sleepy: { durationMs: 2010, oneShot: false },
  idle_blush: { durationMs: 2010, oneShot: false },
  idle_curious: { durationMs: 2010, oneShot: false },
  idle_pout: { durationMs: 2010, oneShot: false },
  idle_bounce: { durationMs: 1005, oneShot: false },
  act_shuffle: { durationMs: 1742, oneShot: false },
  act_suggest: { durationMs: 3545, oneShot: false },
  poke_shock: { durationMs: 1980, oneShot: false },
  act_bow: { durationMs: 2200, oneShot: true },
  act_cheers: { durationMs: 1850, oneShot: true },
  act_cheers_hype: { durationMs: 2306, oneShot: true },
  act_yes: { durationMs: 1800, oneShot: true },
  act_yes_wink: { durationMs: 1876, oneShot: true },
  act_win: { durationMs: 2100, oneShot: true },
  act_drink: { durationMs: 3750, oneShot: true },
  act_drink_uwah: { durationMs: 3618, oneShot: true },
  act_drink_ko: { durationMs: 4084, oneShot: true },
  act_broken: { durationMs: 2200, oneShot: true },
  act_suggest_smug: { durationMs: 2272, oneShot: true },
  act_gasp: { durationMs: 2088, oneShot: true },
  act_relief: { durationMs: 2238, oneShot: true },
  poke_peek: { durationMs: 2546, oneShot: true },
  poke_rock: { durationMs: 2546, oneShot: true },
  poke_flip_shot: { durationMs: 2277, oneShot: true },
  poke_splat: { durationMs: 2538, oneShot: true },
};

// Module-level blob cache shared across Hero, Mini-Dock, Modal, and Spotlight Tour.
const sharedBlobCache = new Map<string, Blob>();
const inflightFetches = new Map<string, Promise<Blob | null>>();

function fetchSpriteBlob(url: string): Promise<Blob | null> {
  const hit = sharedBlobCache.get(url);
  if (hit) return Promise.resolve(hit);
  const existing = inflightFetches.get(url);
  if (existing) return existing;
  const p = fetch(url)
    .then((res) => (res.ok ? res.blob() : null))
    .then((blob) => {
      if (blob) sharedBlobCache.set(url, blob);
      inflightFetches.delete(url);
      return blob;
    })
    .catch(() => {
      inflightFetches.delete(url);
      return null;
    });
  inflightFetches.set(url, p);
  return p;
}

export function preloadFemmeSprites(keys: FemmeSpriteKey[]): void {
  for (const key of keys) {
    const url = FEMME_SPRITES[key];
    if (url && !sharedBlobCache.has(url)) {
      void fetchSpriteBlob(url);
    }
  }
}

const SIZE_CLASSES: Record<'sm' | 'md' | 'lg', string> = {
  sm: 'w-14 h-14 rounded-xl',
  md: 'w-28 h-[118px] sm:w-[120px] sm:h-[128px] rounded-2xl',
  lg: 'w-36 h-[152px] sm:w-44 sm:h-[186px] rounded-2xl',
};

export interface FemmeSpritePlayerProps {
  spriteKey: FemmeSpriteKey;
  idleKey?: FemmeSpriteKey;
  replayNonce?: number;
  size?: 'sm' | 'md' | 'lg';
  reducedMotion?: boolean;
  alt?: string;
  className?: string;
  onClick?: () => void;
  title?: string;
}

export function FemmeSpritePlayer({
  spriteKey,
  idleKey = 'idle_happy',
  replayNonce = 0,
  size = 'md',
  reducedMotion = false,
  alt = 'Femme',
  className = '',
  onClick,
  title,
}: FemmeSpritePlayerProps) {
  const [renderSrc, setRenderSrc] = useState<string>(() => FEMME_SPRITES[spriteKey] ?? FEMME_SPRITES.idle_happy);
  const [prevSrc, setPrevSrc] = useState<string | null>(null);
  const [fadeIn, setFadeIn] = useState(true);
  const [pokeBounce, setPokeBounce] = useState(false);

  const activeObjUrlRef = useRef<string | null>(null);
  const prevObjUrlRef = useRef<string | null>(null);
  const curSrcRef = useRef<string>(FEMME_SPRITES[spriteKey] ?? FEMME_SPRITES.idle_happy);
  const settleTimerRef = useRef<number | null>(null);
  const fadeTimerRef = useRef<number | null>(null);
  const bounceTimerRef = useRef<number | null>(null);

  const clearTimers = () => {
    if (settleTimerRef.current !== null) {
      window.clearTimeout(settleTimerRef.current);
      settleTimerRef.current = null;
    }
    if (fadeTimerRef.current !== null) {
      window.clearTimeout(fadeTimerRef.current);
      fadeTimerRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      clearTimers();
      if (bounceTimerRef.current !== null) window.clearTimeout(bounceTimerRef.current);
      if (activeObjUrlRef.current) {
        URL.revokeObjectURL(activeObjUrlRef.current);
        activeObjUrlRef.current = null;
      }
      if (prevObjUrlRef.current) {
        URL.revokeObjectURL(prevObjUrlRef.current);
        prevObjUrlRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    clearTimers();

    const applySprite = (key: FemmeSpriteKey, allowOneShotReplay: boolean) => {
      const url = FEMME_SPRITES[key];
      const meta = SPRITE_META[key];

      const commitSrc = (nextSrc: string, nextObjUrl: string | null) => {
        if (cancelled) {
          if (nextObjUrl) URL.revokeObjectURL(nextObjUrl);
          return;
        }
        const previous = curSrcRef.current;
        const oldPrevObj = prevObjUrlRef.current;
        prevObjUrlRef.current = activeObjUrlRef.current;
        activeObjUrlRef.current = nextObjUrl;
        curSrcRef.current = nextSrc;

        if (oldPrevObj && oldPrevObj !== prevObjUrlRef.current) {
          URL.revokeObjectURL(oldPrevObj);
        }

        if (previous && previous !== nextSrc && !reducedMotion) {
          setPrevSrc(previous);
          setRenderSrc(nextSrc);
          setFadeIn(false);
          window.requestAnimationFrame(() => {
            window.requestAnimationFrame(() => {
              if (!cancelled) setFadeIn(true);
            });
          });
          fadeTimerRef.current = window.setTimeout(() => {
            if (cancelled) return;
            setPrevSrc(null);
            if (prevObjUrlRef.current) {
              URL.revokeObjectURL(prevObjUrlRef.current);
              prevObjUrlRef.current = null;
            }
          }, 260);
        } else {
          setPrevSrc(null);
          if (prevObjUrlRef.current) {
            URL.revokeObjectURL(prevObjUrlRef.current);
            prevObjUrlRef.current = null;
          }
          setRenderSrc(nextSrc);
          setFadeIn(true);
        }
      };

      if (allowOneShotReplay && meta.oneShot && !reducedMotion) {
        const cached = sharedBlobCache.get(url);
        if (cached) {
          const objUrl = URL.createObjectURL(cached);
          commitSrc(objUrl, objUrl);
        } else {
          commitSrc(url, null);
          void fetchSpriteBlob(url);
        }
        settleTimerRef.current = window.setTimeout(() => {
          if (!cancelled && idleKey !== key) {
            applySprite(idleKey, false);
          }
        }, meta.durationMs + 80);
      } else {
        commitSrc(url, null);
      }
    };

    const targetMeta = SPRITE_META[spriteKey];
    if (targetMeta.oneShot && !reducedMotion) {
      const url = FEMME_SPRITES[spriteKey];
      const cached = sharedBlobCache.get(url);
      if (cached) {
        const objUrl = URL.createObjectURL(cached);
        const previous = curSrcRef.current;
        const oldPrevObj = prevObjUrlRef.current;
        prevObjUrlRef.current = activeObjUrlRef.current;
        activeObjUrlRef.current = objUrl;
        curSrcRef.current = objUrl;
        if (oldPrevObj && oldPrevObj !== prevObjUrlRef.current) {
          URL.revokeObjectURL(oldPrevObj);
        }
        if (previous && previous !== objUrl) {
          setPrevSrc(previous);
          setRenderSrc(objUrl);
          setFadeIn(false);
          window.requestAnimationFrame(() => {
            window.requestAnimationFrame(() => {
              if (!cancelled) setFadeIn(true);
            });
          });
          fadeTimerRef.current = window.setTimeout(() => {
            if (cancelled) return;
            setPrevSrc(null);
            if (prevObjUrlRef.current) {
              URL.revokeObjectURL(prevObjUrlRef.current);
              prevObjUrlRef.current = null;
            }
          }, 260);
        } else {
          setRenderSrc(objUrl);
          setFadeIn(true);
        }
        settleTimerRef.current = window.setTimeout(() => {
          if (!cancelled && idleKey !== spriteKey) {
            applySprite(idleKey, false);
          }
        }, targetMeta.durationMs + 80);
        return () => {
          cancelled = true;
          clearTimers();
        };
      }
      // Cache miss: show sprite immediately and warm blob cache for future replays.
      void fetchSpriteBlob(url);
    }

    applySprite(spriteKey, true);

    return () => {
      cancelled = true;
      clearTimers();
    };
  }, [spriteKey, idleKey, replayNonce, reducedMotion]);

  const handleClick = () => {
    if (!onClick) return;
    if (!reducedMotion) {
      setPokeBounce(true);
      if (bounceTimerRef.current !== null) window.clearTimeout(bounceTimerRef.current);
      bounceTimerRef.current = window.setTimeout(() => setPokeBounce(false), 260);
    }
    onClick();
  };

  const frameStyle = {
    background: 'var(--mascot-screen-bg)',
    borderColor: 'var(--mascot-bezel)',
  };

  const inner = (
    <span
      className={`relative block shrink-0 overflow-hidden border shadow-sm select-none ${SIZE_CLASSES[size]} ${
        pokeBounce ? 'scale-95' : 'scale-100'
      } transition-transform duration-150 ${className}`}
      style={frameStyle}
    >
      <span
        aria-hidden="true"
        className="absolute inset-0 pointer-events-none opacity-70"
        style={{
          backgroundImage:
            'linear-gradient(to right, var(--mascot-screen-grid) 1px, transparent 1px), linear-gradient(to bottom, var(--mascot-screen-grid) 1px, transparent 1px)',
          backgroundSize: '12px 12px',
        }}
      />
      {prevSrc && (
        <img
          src={prevSrc}
          alt=""
          aria-hidden="true"
          className="absolute inset-0 w-full h-full object-contain object-bottom pointer-events-none"
          style={{
            opacity: fadeIn ? 0 : 1,
            transition: 'opacity 220ms ease-out',
          }}
        />
      )}
      <img
        src={renderSrc}
        alt={alt}
        draggable={false}
        className="relative w-full h-full object-contain object-bottom pointer-events-none"
        style={{
          opacity: fadeIn ? 1 : 0,
          transition: reducedMotion ? 'none' : 'opacity 220ms ease-out',
        }}
      />
    </span>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={handleClick}
        title={title}
        aria-label={title || alt}
        className="group relative inline-flex shrink-0 rounded-2xl focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] focus-visible:outline-offset-2 active:scale-95 transition-transform"
      >
        {inner}
      </button>
    );
  }

  return inner;
}
