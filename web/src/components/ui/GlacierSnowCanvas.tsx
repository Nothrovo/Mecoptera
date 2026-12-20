import { useEffect, useRef } from 'react';
import {
  DEFAULT_WORKSPACE_APPEARANCE,
  hexToHsl,
  hslToHex,
  normalizeHex,
  type WorkspaceEffectKey,
  type WorkspaceThemeKey,
} from '../../lib/workspaceTheme';

type WorkspaceTheme = WorkspaceThemeKey;

interface SnowParticle {
  layer: 'crystal' | 'bokeh' | 'grain';
  x: number;
  y: number;
  r: number;
  vy: number;
  vx: number;
  swayAmp: number;
  phase: number;
  rot: number;
  rotSpeed: number;
  alpha: number;
}

interface FireflyParticle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  angle: number;
  r: number;
  glowR: number;
  pulsePhase: number;
  pulseSpeed: number;
}

interface FireworkSpark {
  x: number;
  y: number;
  px: number;
  py: number;
  vx: number;
  vy: number;
  life: number;
  decay: number;
  color: string;
  size: number;
  glitter: boolean;
  phase: number;
}

interface FireworkFlash {
  x: number;
  y: number;
  color: string;
  rgb: { r: number; g: number; b: number };
  maxR: number;
  life: number;
  decay: number;
}

interface StarParticle {
  x: number;
  y: number;
  r: number;
  baseAlpha: number;
  phase: number;
  speed: number;
  color: string;
  isGlint: boolean;
}

interface CloudWisp {
  x: number;
  y: number;
  rx: number;
  ry: number;
  vx: number;
  tone: 0 | 1 | 2;
}

interface CometParticle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  speed: number;
  tailLen: number;
  width: number;
  headR: number;
  color: string;
  rgb: { r: number; g: number; b: number };
  alpha: number;
  hero: boolean;
  delay: number;
  emberTimer: number;
}

interface CometEmber {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  life: number;
  decay: number;
  color: string;
}

interface CanvasSprites {
  crystal: HTMLCanvasElement;
  bokeh: HTMLCanvasElement;
  clouds: [HTMLCanvasElement, HTMLCanvasElement, HTMLCanvasElement];
  fireflyGlow: HTMLCanvasElement;
  flashCache: Map<string, HTMLCanvasElement>;
  cometHeadCache: Map<string, HTMLCanvasElement>;
}

function rand(min: number, max: number): number {
  return min + Math.random() * (max - min);
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const clean = hex.replace('#', '');
  const num = parseInt(clean, 16);
  return {
    r: (num >> 16) & 255,
    g: (num >> 8) & 255,
    b: num & 255,
  };
}

function makeCanvas(w: number, h: number): [HTMLCanvasElement, CanvasRenderingContext2D | null] {
  const el = document.createElement('canvas');
  el.width = w;
  el.height = h;
  return [el, el.getContext('2d')];
}

function buildSprites(dark: boolean, customAccent: string): CanvasSprites {
  const accentNorm = customAccent ? normalizeHex(customAccent) : null;
  const accentRgb = accentNorm ? hexToRgb(accentNorm) : null;
  const accentHsl = accentNorm ? hexToHsl(accentNorm) : null;
  const softRgb = accentHsl ? hexToRgb(hslToHex(accentHsl.h, Math.min(82, Math.max(24, accentHsl.s)), dark ? 76 : 62)) : null;

  // Dendritic snow crystal (24x24, radius ~10 centered at 12,12)
  const [crystal, cCtx] = makeCanvas(24, 24);
  if (cCtx) {
    cCtx.translate(12, 12);
    cCtx.strokeStyle = accentNorm
      ? dark
        ? hslToHex(accentHsl!.h, Math.min(80, accentHsl!.s), 86)
        : hslToHex(accentHsl!.h, Math.min(85, accentHsl!.s), 40)
      : dark
        ? '#e0f2fe'
        : '#0284c7';
    cCtx.lineWidth = 1.15;
    cCtx.lineCap = 'round';
    const r = 10;
    const bPos = r * 0.58;
    const bLen = r * 0.28;
    for (let i = 0; i < 6; i++) {
      cCtx.rotate(Math.PI / 3);
      cCtx.beginPath();
      cCtx.moveTo(0, 0);
      cCtx.lineTo(r, 0);
      cCtx.moveTo(bPos, 0);
      cCtx.lineTo(bPos + bLen * 0.65, -bLen * 0.65);
      cCtx.moveTo(bPos, 0);
      cCtx.lineTo(bPos + bLen * 0.65, bLen * 0.65);
      cCtx.stroke();
    }
  }

  // Snow bokeh orb (32x32)
  const [bokeh, bCtx] = makeCanvas(32, 32);
  if (bCtx) {
    const g = bCtx.createRadialGradient(16, 16, 0, 16, 16, 16);
    if (softRgb) {
      g.addColorStop(0, dark ? `rgba(${softRgb.r}, ${softRgb.g}, ${softRgb.b}, 1)` : 'rgba(255, 255, 255, 1)');
      g.addColorStop(1, `rgba(${softRgb.r}, ${softRgb.g}, ${softRgb.b}, 0)`);
    } else if (dark) {
      g.addColorStop(0, 'rgba(186, 230, 253, 1)');
      g.addColorStop(1, 'rgba(186, 230, 253, 0)');
    } else {
      g.addColorStop(0, 'rgba(255, 255, 255, 1)');
      g.addColorStop(1, 'rgba(186, 230, 253, 0)');
    }
    bCtx.fillStyle = g;
    bCtx.fillRect(0, 0, 32, 32);
  }

  // Soft cloud wisps (128x128 each, stretched via drawImage)
  const cloudTone = (tone: 0 | 1 | 2): HTMLCanvasElement => {
    const [cl, clCtx] = makeCanvas(128, 128);
    if (clCtx) {
      const g = clCtx.createRadialGradient(64, 64, 0, 64, 64, 64);
      if (accentRgb) {
        if (dark) {
          const a = tone === 0 ? 0.11 : tone === 1 ? 0.085 : 0.055;
          const mid = tone === 0 ? 0.05 : tone === 1 ? 0.035 : 0.02;
          g.addColorStop(0, `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${a})`);
          g.addColorStop(0.5, `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${mid})`);
          g.addColorStop(1, `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, 0)`);
        } else {
          const tRgb = softRgb ?? accentRgb;
          const lColor = tone === 2 ? `rgba(${tRgb.r}, ${tRgb.g}, ${tRgb.b}, 0.24)` : 'rgba(255, 255, 255, 0.36)';
          const lMid = tone === 2 ? `rgba(${tRgb.r}, ${tRgb.g}, ${tRgb.b}, 0.09)` : 'rgba(255, 255, 255, 0.15)';
          g.addColorStop(0, lColor);
          g.addColorStop(0.52, lMid);
          g.addColorStop(1, 'rgba(255, 255, 255, 0)');
        }
      } else if (dark) {
        const cColor =
          tone === 0
            ? 'rgba(79, 70, 229, 0.11)'
            : tone === 1
              ? 'rgba(99, 102, 241, 0.09)'
              : 'rgba(148, 163, 224, 0.06)';
        const cMid =
          tone === 0
            ? 'rgba(79, 70, 229, 0.05)'
            : tone === 1
              ? 'rgba(99, 102, 241, 0.035)'
              : 'rgba(148, 163, 224, 0.025)';
        g.addColorStop(0, cColor);
        g.addColorStop(0.5, cMid);
        g.addColorStop(1, 'rgba(79, 70, 229, 0)');
      } else {
        const lColor = tone === 2 ? 'rgba(224, 231, 255, 0.28)' : 'rgba(255, 255, 255, 0.36)';
        const lMid = tone === 2 ? 'rgba(224, 231, 255, 0.11)' : 'rgba(255, 255, 255, 0.15)';
        g.addColorStop(0, lColor);
        g.addColorStop(0.52, lMid);
        g.addColorStop(1, 'rgba(255, 255, 255, 0)');
      }
      clCtx.fillStyle = g;
      clCtx.fillRect(0, 0, 128, 128);
    }
    return cl;
  };

  // Firefly glow (48x48)
  const [fireflyGlow, fCtx] = makeCanvas(48, 48);
  if (fCtx) {
    const g = fCtx.createRadialGradient(24, 24, 0, 24, 24, 24);
    if (accentRgb) {
      g.addColorStop(0, dark ? 'rgba(255, 251, 235, 1)' : `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, 1)`);
      g.addColorStop(0.42, `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${dark ? 0.72 : 0.62})`);
      g.addColorStop(1, `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, 0)`);
    } else if (dark) {
      g.addColorStop(0, 'rgba(255, 251, 235, 1)');
      g.addColorStop(0.38, 'rgba(245, 158, 11, 0.72)');
      g.addColorStop(1, 'rgba(245, 158, 11, 0)');
    } else {
      g.addColorStop(0, 'rgba(217, 119, 6, 1)');
      g.addColorStop(0.45, 'rgba(245, 158, 11, 0.65)');
      g.addColorStop(1, 'rgba(245, 158, 11, 0)');
    }
    fCtx.fillStyle = g;
    fCtx.fillRect(0, 0, 48, 48);
  }

  return {
    crystal,
    bokeh,
    clouds: [cloudTone(0), cloudTone(1), cloudTone(2)],
    fireflyGlow,
    flashCache: new Map<string, HTMLCanvasElement>(),
    cometHeadCache: new Map<string, HTMLCanvasElement>(),
  };
}

function getCometHeadSprite(
  sprites: CanvasSprites,
  dark: boolean,
  color: string,
  rgb: { r: number; g: number; b: number },
): HTMLCanvasElement {
  const cached = sprites.cometHeadCache.get(color);
  if (cached) return cached;
  const [el, hCtx] = makeCanvas(36, 36);
  if (hCtx) {
    const g = hCtx.createRadialGradient(18, 18, 0, 18, 18, 18);
    g.addColorStop(0, dark ? 'rgba(255, 255, 255, 1)' : `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 1)`);
    g.addColorStop(0.28, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${dark ? 0.85 : 0.72})`);
    g.addColorStop(0.62, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${dark ? 0.25 : 0.20})`);
    g.addColorStop(1, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0)`);
    hCtx.fillStyle = g;
    hCtx.fillRect(0, 0, 36, 36);

    // Subtle 4-point star flare
    hCtx.strokeStyle = dark ? 'rgba(255, 255, 255, 0.85)' : `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.65)`;
    hCtx.lineWidth = 1.2;
    hCtx.lineCap = 'round';
    hCtx.beginPath();
    hCtx.moveTo(9, 18);
    hCtx.lineTo(27, 18);
    hCtx.moveTo(18, 9);
    hCtx.lineTo(18, 27);
    hCtx.stroke();
  }
  sprites.cometHeadCache.set(color, el);
  return el;
}

function getFlashSprite(
  sprites: CanvasSprites,
  dark: boolean,
  color: string,
  rgb: { r: number; g: number; b: number },
): HTMLCanvasElement {
  const cached = sprites.flashCache.get(color);
  if (cached) return cached;
  const [el, fCtx] = makeCanvas(64, 64);
  if (fCtx) {
    const g = fCtx.createRadialGradient(32, 32, 0, 32, 32, 32);
    const coreA = dark ? 0.56 : 0.40;
    const midA = dark ? 0.38 : 0.28;
    g.addColorStop(0, `rgba(255, 255, 255, ${coreA})`);
    g.addColorStop(0.38, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${midA})`);
    g.addColorStop(1, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0)`);
    fCtx.fillStyle = g;
    fCtx.fillRect(0, 0, 64, 64);
  }
  sprites.flashCache.set(color, el);
  return el;
}

const VALID_EFFECTS: ReadonlySet<string> = new Set(['snow', 'fireworks', 'fireflies', 'comet', 'none']);

function readThemeFlags(): {
  isDark: boolean;
  ws: WorkspaceTheme;
  effect: WorkspaceEffectKey;
  customAccent: string;
} {
  const root = document.documentElement;
  const dsTheme = root.dataset.theme;
  const isDark =
    dsTheme === 'dark' || (dsTheme !== 'light' && window.matchMedia?.('(prefers-color-scheme: dark)').matches);
  const dsWs = root.dataset.workspace;
  const ws: WorkspaceTheme = dsWs === 'soc' || dsWs === 'poc' ? dsWs : 'asoc';
  const dsEffect = root.dataset.wsEffect;
  const effect: WorkspaceEffectKey =
    dsEffect && VALID_EFFECTS.has(dsEffect)
      ? (dsEffect as WorkspaceEffectKey)
      : DEFAULT_WORKSPACE_APPEARANCE[ws].effect;
  const customAccent = root.dataset.wsAccent ?? '';
  return { isDark, ws, effect, customAccent };
}

function pickCometPalette(isDark: boolean, customAccent: string): string[] {
  const base = isDark
    ? ['#7dd3fc', '#e0f2fe', '#a5b4fc', '#fde68a']
    : ['#0284c7', '#4f46e5', '#d97706', '#0ea5e9'];
  const norm = customAccent ? normalizeHex(customAccent) : null;
  if (!norm) return base;
  const hsl = hexToHsl(norm);
  const comp1 = hslToHex((hsl.h + 24) % 360, Math.min(92, Math.max(35, hsl.s)), isDark ? 76 : 45);
  const primary = hslToHex(hsl.h, Math.min(95, Math.max(38, hsl.s)), isDark ? 72 : 42);
  return isDark ? [primary, '#f8fafc', comp1, primary] : [primary, comp1, primary, '#334155'];
}

function createComet(
  width: number,
  height: number,
  palette: string[],
  staggerSec: number,
): CometParticle {
  const hero = Math.random() < 0.25;
  const angleDeg = rand(130, 142);
  const rad = (angleDeg * Math.PI) / 180;
  const speed = hero ? rand(300, 420) : rand(210, 320);
  const color = palette[Math.floor(Math.random() * palette.length)];
  const spawnOnTop = Math.random() < 0.72;
  const x = spawnOnTop ? rand(width * 0.16, width * 1.12) : rand(width + 20, width + 180);
  const y = spawnOnTop ? rand(-160, -24) : rand(-20, height * 0.56);

  return {
    x,
    y,
    vx: Math.cos(rad) * speed,
    vy: Math.sin(rad) * speed,
    speed,
    tailLen: hero ? rand(150, 230) : rand(80, 140),
    width: hero ? rand(2.2, 3.0) : rand(1.2, 1.9),
    headR: hero ? rand(13, 18) : rand(8, 12),
    color,
    rgb: hexToRgb(color),
    alpha: hero ? rand(0.86, 1) : rand(0.58, 0.85),
    hero,
    delay: staggerSec,
    emberTimer: 0,
  };
}

function createSnowParticle(width: number, height: number, randomY: boolean): SnowParticle {
  const roll = Math.random();
  const layer: SnowParticle['layer'] = roll < 0.24 ? 'crystal' : roll < 0.56 ? 'bokeh' : 'grain';
  return {
    layer,
    x: Math.random() * width,
    y: randomY ? Math.random() * height : -16,
    r: layer === 'crystal' ? rand(4.5, 7.5) : layer === 'bokeh' ? rand(3.5, 6.5) : rand(1.1, 2.3),
    vy: layer === 'crystal' ? rand(0.22, 0.38) : layer === 'bokeh' ? rand(0.14, 0.26) : rand(0.26, 0.50),
    vx: rand(-0.14, 0.14),
    swayAmp: rand(0.10, 0.28),
    phase: rand(0, Math.PI * 2),
    rot: rand(0, Math.PI * 2),
    rotSpeed: rand(-0.008, 0.008),
    alpha: layer === 'crystal' ? rand(0.40, 0.64) : layer === 'bokeh' ? rand(0.15, 0.28) : rand(0.34, 0.70),
  };
}

function createFireflyParticle(width: number, height: number): FireflyParticle {
  return {
    x: Math.random() * width,
    y: Math.random() * height,
    vx: rand(-0.20, 0.20),
    vy: rand(-0.15, 0.15),
    angle: rand(0, Math.PI * 2),
    r: rand(1.2, 2.1),
    glowR: rand(9, 16),
    pulsePhase: rand(0, Math.PI * 2),
    pulseSpeed: rand(0.018, 0.034),
  };
}

export function GlacierSnowCanvas({ enabled = true }: { enabled?: boolean }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    if (!enabled) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    if (mq.matches) return;

    let { isDark, effect, customAccent } = readThemeFlags();
    let sprites = buildSprites(isDark, customAccent);
    let width = window.innerWidth;
    let height = window.innerHeight;

    let snowParticles: SnowParticle[] = [];
    let fireflies: FireflyParticle[] = [];
    let sparks: FireworkSpark[] = [];
    let flashes: FireworkFlash[] = [];
    let stars: StarParticle[] = [];
    let clouds: CloudWisp[] = [];
    let comets: CometParticle[] = [];
    let embers: CometEmber[] = [];
    let nextFireworkAt = 0;
    let lastFireworkTickAt = 0;
    let lastCometTickAt = 0;
    let scrollingUntil = 0;
    let resizeTimer = 0;
    let rafId = 0;
    let lastFrameAt = 0;
    const companionTimers = new Set<number>();

    const clearTimers = () => {
      companionTimers.forEach((id) => window.clearTimeout(id));
      companionTimers.clear();
    };

    const burstFirework = (
      x: number,
      y: number,
      color: string,
      innerColor: string,
      sizeTier: 'small' | 'medium' | 'large',
    ) => {
      const isSmall = sizeTier === 'small';
      const isLarge = sizeTier === 'large';
      const vpScale = Math.min(1.22, Math.max(0.85, Math.min(width, height) / 860));

      flashes.push({
        x,
        y,
        color,
        rgb: hexToRgb(color),
        maxR: (isLarge ? 50 : isSmall ? 26 : 36) * vpScale,
        life: 1,
        decay: 3.6,
      });

      const count = isSmall
        ? 14 + Math.floor(Math.random() * 5)
        : isLarge
          ? 30 + Math.floor(Math.random() * 9)
          : 22 + Math.floor(Math.random() * 7);
      const speedMin = (isSmall ? 58 : isLarge ? 105 : 82) * vpScale;
      const speedMax = (isSmall ? 118 : isLarge ? 205 : 162) * vpScale;
      const scale = isSmall ? rand(0.65, 0.85) : isLarge ? rand(1.40, 1.72) : rand(1.0, 1.25);

      for (let i = 0; i < count; i++) {
        const angle = (Math.PI * 2 * i) / count + rand(-0.07, 0.07);
        const speed = rand(speedMin, speedMax);
        sparks.push({
          x,
          y,
          px: x,
          py: y,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed,
          life: 1,
          decay: isSmall ? rand(0.95, 1.22) : isLarge ? rand(0.68, 0.90) : rand(0.80, 1.05),
          color,
          size: rand(1.05, 1.6) * Math.min(1.30, Math.max(0.85, scale * 0.72)),
          glitter: i % 3 === 0,
          phase: rand(0, Math.PI * 2),
        });
      }

      if (isLarge) {
        const innerCount = 10 + Math.floor(Math.random() * 4);
        for (let i = 0; i < innerCount; i++) {
          const angle = (Math.PI * 2 * i) / innerCount + rand(-0.1, 0.1);
          const speed = rand(46, 92) * vpScale;
          sparks.push({
            x,
            y,
            px: x,
            py: y,
            vx: Math.cos(angle) * speed,
            vy: Math.sin(angle) * speed,
            life: 1,
            decay: rand(0.82, 1.12),
            color: innerColor,
            size: rand(0.95, 1.4),
            glitter: true,
            phase: rand(0, Math.PI * 2),
          });
        }
      }
    };

    const spawnRandomBurst = (forcedSize?: 'small' | 'medium' | 'large') => {
      if (document.hidden || document.querySelector('dialog[open]') !== null) return;
      if (sparks.length >= 130) return;
      const x = rand(width * 0.10, width * 0.90);
      const tier = Math.random();
      const y =
        tier < 0.30
          ? rand(height * 0.48, height * 0.70)
          : tier < 0.68
            ? rand(height * 0.26, height * 0.48)
            : rand(height * 0.10, height * 0.26);

      const sizeRoll = Math.random();
      const sizeTier: 'small' | 'medium' | 'large' =
        forcedSize ?? (sizeRoll < 0.35 ? 'small' : sizeRoll < 0.75 ? 'medium' : 'large');

      const paletteDark = ['#818cf8', '#fbbf24', '#f472b6', '#38bdf8', '#fb923c', '#c084fc'];
      const paletteLight = ['#4338ca', '#d97706', '#db2777', '#0284c7', '#ea580c', '#7c3aed'];
      const palette = isDark ? paletteDark : paletteLight;
      const colorIdx = Math.floor(Math.random() * palette.length);
      const color = palette[colorIdx];
      const innerColor = palette[(colorIdx + 2) % palette.length];
      burstFirework(x, y, color, innerColor, sizeTier);
    };

    const initPool = () => {
      clearTimers();
      lastFireworkTickAt = 0;
      lastCometTickAt = 0;
      snowParticles = [];
      fireflies = [];
      sparks = [];
      flashes = [];
      stars = [];
      clouds = [];
      comets = [];
      embers = [];

      if (effect === 'none') {
        ctx.clearRect(0, 0, width, height);
        return;
      }

      if (effect === 'snow') {
        const count = width >= 1280 ? 48 : width >= 768 ? 38 : 28;
        for (let i = 0; i < count; i++) {
          snowParticles.push(createSnowParticle(width, height, true));
        }
      } else if (effect === 'fireflies') {
        const count = width >= 768 ? 17 : 12;
        for (let i = 0; i < count; i++) {
          fireflies.push(createFireflyParticle(width, height));
        }
      } else if (effect === 'fireworks') {
        const starCount = width >= 1280 ? 64 : 44;
        const starTones = ['#f8fafc', '#e0e7ff', '#c7d2fe', '#fef3c7'];
        for (let i = 0; i < starCount; i++) {
          const isGlint = i < 6;
          stars.push({
            x: Math.random() * width,
            y: Math.random() * height * 0.78,
            r: isGlint ? rand(1.3, 1.8) : rand(0.6, 1.4),
            baseAlpha: isGlint ? rand(0.45, 0.72) : rand(0.22, 0.62),
            phase: rand(0, Math.PI * 2),
            speed: rand(0.014, 0.036),
            color: starTones[i % starTones.length],
            isGlint,
          });
        }
        for (let i = 0; i < 6; i++) {
          clouds.push({
            x: rand(-width * 0.1, width * 1.1),
            y: rand(height * 0.08, height * 0.56),
            rx: rand(width * 0.16, width * 0.28),
            ry: rand(height * 0.08, height * 0.16),
            vx: rand(0.035, 0.09) * (i % 2 === 0 ? 1 : -0.7),
            tone: (i % 3) as 0 | 1 | 2,
          });
        }
        nextFireworkAt = performance.now() + rand(1300, 2100);
        const openTid = window.setTimeout(() => {
          companionTimers.delete(openTid);
          if (effect === 'fireworks') spawnRandomBurst('medium');
        }, 450);
        companionTimers.add(openTid);
      } else if (effect === 'comet') {
        const starCount = width >= 1280 ? 40 : 28;
        const starTones = ['#f8fafc', '#e0f2fe', '#e0e7ff', '#fef3c7'];
        for (let i = 0; i < starCount; i++) {
          const isGlint = i < 5;
          stars.push({
            x: Math.random() * width,
            y: Math.random() * height * 0.85,
            r: isGlint ? rand(1.2, 1.7) : rand(0.55, 1.3),
            baseAlpha: isGlint ? rand(0.42, 0.72) : rand(0.20, 0.58),
            phase: rand(0, Math.PI * 2),
            speed: rand(0.014, 0.032),
            color: starTones[i % starTones.length],
            isGlint,
          });
        }
        const palette = pickCometPalette(isDark, customAccent);
        const cometCount = width >= 1280 ? 8 : 5;
        for (let i = 0; i < cometCount; i++) {
          comets.push(createComet(width, height, palette, rand(0, 3.8)));
        }
      }
    };

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width;
      canvas.height = height;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      initPool();
    };

    const onResize = () => {
      if (resizeTimer) window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        resizeTimer = 0;
        resize();
      }, 120);
    };

    const onScroll = () => {
      scrollingUntil = performance.now() + 140;
    };

    resize();

    const tick = (now: number) => {
      if (effect === 'none') {
        rafId = 0;
        return;
      }

      const hasActiveDialog = document.querySelector('dialog[open]') !== null;
      if (document.hidden || now < scrollingUntil || hasActiveDialog) {
        lastFireworkTickAt = 0;
        lastCometTickAt = 0;
        rafId = window.requestAnimationFrame(tick);
        return;
      }

      const targetInterval =
        effect === 'fireworks'
          ? sparks.length > 0 || flashes.length > 0
            ? 1000 / 24
            : 1000 / 15
          : effect === 'comet'
            ? 1000 / 24
            : 1000 / 20;

      const elapsed = lastFrameAt > 0 ? now - lastFrameAt : targetInterval;
      if (elapsed >= targetInterval) {
        lastFrameAt = now;
        const dtScale = Math.min(2.5, Math.max(0.5, elapsed / (1000 / 30)));
        ctx.clearRect(0, 0, width, height);

        if (effect === 'snow') {
          const grainFill = isDark ? '#e0f2fe' : '#ffffff';
          ctx.lineWidth = 0.7;
          if (!isDark) ctx.strokeStyle = customAccent ? `${customAccent}66` : 'rgba(2, 132, 199, 0.35)';

          for (let i = 0; i < snowParticles.length; i++) {
            const p = snowParticles[i];
            p.phase += 0.014 * dtScale;
            p.x += (p.vx + Math.sin(p.phase) * p.swayAmp) * dtScale;
            p.y += p.vy * dtScale;
            p.rot += p.rotSpeed * dtScale;

            if (p.y > height + 18) {
              snowParticles[i] = createSnowParticle(width, height, false);
              continue;
            }
            if (p.x < -18) p.x = width + 18;
            if (p.x > width + 18) p.x = -18;

            if (p.layer === 'crystal') {
              const cos = Math.cos(p.rot);
              const sin = Math.sin(p.rot);
              ctx.globalAlpha = isDark ? p.alpha : p.alpha * 0.85;
              ctx.setTransform(cos, sin, -sin, cos, p.x, p.y);
              ctx.drawImage(sprites.crystal, -p.r, -p.r, p.r * 2, p.r * 2);
              ctx.setTransform(1, 0, 0, 1, 0, 0);
            } else if (p.layer === 'bokeh') {
              ctx.globalAlpha = isDark ? p.alpha : Math.min(0.82, p.alpha + 0.35);
              ctx.drawImage(sprites.bokeh, p.x - p.r, p.y - p.r, p.r * 2, p.r * 2);
            } else {
              ctx.globalAlpha = isDark ? p.alpha : Math.min(0.92, p.alpha + 0.25);
              ctx.fillStyle = grainFill;
              ctx.beginPath();
              ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
              ctx.fill();
              if (!isDark) ctx.stroke();
            }
          }
          ctx.globalAlpha = 1;
        } else if (effect === 'fireworks') {
          // 1. Pre-rendered soft blurred clouds (zero radial gradient allocations per frame)
          ctx.globalAlpha = 1;
          for (let i = 0; i < clouds.length; i++) {
            const c = clouds[i];
            c.x += c.vx * dtScale;
            if (c.x - c.rx > width + 30) c.x = -c.rx - 20;
            if (c.x + c.rx < -30) c.x = width + c.rx + 20;
            ctx.drawImage(sprites.clouds[c.tone], c.x - c.rx, c.y - c.ry, c.rx * 2, c.ry * 2);
          }

          // 2. Twinkling night stars (no per-star save/restore)
          const starLightColor = customAccent || '#4f46e5';
          ctx.lineWidth = 0.75;
          for (let i = 0; i < stars.length; i++) {
            const st = stars[i];
            st.phase += st.speed * dtScale;
            const tw = 0.45 + 0.55 * Math.sin(st.phase);
            const alpha = isDark
              ? Math.min(0.78, st.baseAlpha * (0.45 + 0.75 * tw))
              : Math.min(0.38, st.baseAlpha * 0.52 * tw);

            ctx.globalAlpha = alpha;
            ctx.fillStyle = isDark ? st.color : starLightColor;
            ctx.beginPath();
            ctx.arc(st.x, st.y, st.r, 0, Math.PI * 2);
            ctx.fill();

            if (st.isGlint && tw > 0.55) {
              const arm = st.r * (2.3 + tw * 1.1);
              ctx.strokeStyle = isDark ? st.color : starLightColor;
              ctx.beginPath();
              ctx.moveTo(st.x - arm, st.y);
              ctx.lineTo(st.x + arm, st.y);
              ctx.moveTo(st.x, st.y - arm);
              ctx.lineTo(st.x, st.y + arm);
              ctx.stroke();
            }
          }

          // 3. Festival fireworks (direct random-position bursts, cached flash sprites)
          const dt =
            lastFireworkTickAt > 0
              ? Math.min(0.06, Math.max(0.008, (now - lastFireworkTickAt) / 1000))
              : targetInterval / 1000;
          lastFireworkTickAt = now;

          if (now > nextFireworkAt) {
            spawnRandomBurst();
            if (Math.random() < 0.25) {
              const tid = window.setTimeout(() => {
                companionTimers.delete(tid);
                if (effect === 'fireworks') spawnRandomBurst('small');
              }, 280);
              companionTimers.add(tid);
            }
            nextFireworkAt = now + rand(1350, 2350);
          }

          for (let i = flashes.length - 1; i >= 0; i--) {
            const fl = flashes[i];
            fl.life -= fl.decay * dt;
            if (fl.life <= 0) {
              flashes.splice(i, 1);
              continue;
            }
            const progress = 1 - fl.life;
            const curR = Math.max(4, fl.maxR * (0.28 + 0.72 * Math.sqrt(progress)));
            const sp = getFlashSprite(sprites, isDark, fl.color, fl.rgb);
            ctx.globalAlpha = Math.max(0, fl.life);
            ctx.drawImage(sp, fl.x - curR, fl.y - curR, curR * 2, curR * 2);
          }

          if (sparks.length > 0) {
            const sparkDrag = Math.pow(0.18, dt);
            const alphaCap = isDark ? 0.78 : 0.66;
            const haloAlpha = isDark ? 0.20 : 0.15;
            ctx.lineCap = 'round';
            ctx.fillStyle = '#ffffff';

            for (let i = sparks.length - 1; i >= 0; i--) {
              const s = sparks[i];
              s.px = s.x;
              s.py = s.y;
              s.vx *= sparkDrag;
              s.vy = s.vy * sparkDrag + 58 * dt;
              s.x += s.vx * dt;
              s.y += s.vy * dt;
              s.life -= s.decay * dt;

              if (s.life <= 0) {
                sparks.splice(i, 1);
                continue;
              }

              const flicker = s.glitter ? 0.74 + 0.26 * Math.sin(now * 0.028 + s.phase) : 1;
              const coreW = s.size * 1.15;
              ctx.strokeStyle = s.color;

              ctx.globalAlpha = Math.max(0, s.life * haloAlpha * flicker);
              ctx.lineWidth = coreW * 2.5;
              ctx.beginPath();
              ctx.moveTo(s.px, s.py);
              ctx.lineTo(s.x, s.y);
              ctx.stroke();

              ctx.globalAlpha = Math.max(0, s.life * alphaCap * flicker);
              ctx.lineWidth = coreW;
              ctx.beginPath();
              ctx.moveTo(s.px, s.py);
              ctx.lineTo(s.x, s.y);
              ctx.stroke();

              if (s.life > 0.78) {
                ctx.globalAlpha = (s.life - 0.78) * (isDark ? 1.8 : 1.1);
                ctx.beginPath();
                ctx.arc(s.x, s.y, coreW * 0.55, 0, Math.PI * 2);
                ctx.fill();
              }
            }
          }
          ctx.globalAlpha = 1;
        } else if (effect === 'fireflies') {
          const coreColor = customAccent && !isDark ? customAccent : isDark ? '#fffbeb' : '#b45309';
          ctx.fillStyle = coreColor;
          for (let i = 0; i < fireflies.length; i++) {
            const f = fireflies[i];
            f.angle += rand(-0.14, 0.14) * dtScale;
            const drag = Math.pow(0.96, dtScale);
            f.vx = f.vx * drag + Math.cos(f.angle) * 0.022 * dtScale;
            f.vy = f.vy * drag + Math.sin(f.angle) * 0.018 * dtScale;
            f.x += f.vx * dtScale;
            f.y += f.vy * dtScale;
            f.pulsePhase += f.pulseSpeed * dtScale;

            if (f.x < -20) f.x = width + 20;
            if (f.x > width + 20) f.x = -20;
            if (f.y < -20) f.y = height + 20;
            if (f.y > height + 20) f.y = -20;

            const pulse = 0.12 + 0.88 * Math.pow(0.5 + 0.5 * Math.sin(f.pulsePhase), 2.5);
            const glowAlpha = Math.min(isDark ? 0.70 : 0.62, (isDark ? 0.435 : 0.336) * pulse);
            ctx.globalAlpha = glowAlpha;
            ctx.drawImage(sprites.fireflyGlow, f.x - f.glowR, f.y - f.glowR, f.glowR * 2, f.glowR * 2);

            ctx.globalAlpha = isDark ? 0.32 + 0.42 * pulse : 0.30 + 0.38 * pulse;
            ctx.beginPath();
            ctx.arc(f.x, f.y, f.r * (0.7 + 0.35 * pulse), 0, Math.PI * 2);
            ctx.fill();
          }
          ctx.globalAlpha = 1;
        } else if (effect === 'comet') {
          const dt =
            lastCometTickAt > 0
              ? Math.min(0.06, Math.max(0.008, (now - lastCometTickAt) / 1000))
              : targetInterval / 1000;
          lastCometTickAt = now;

          // 1. Twinkling background stars
          const starLightColor = customAccent || '#0284c7';
          ctx.lineWidth = 0.7;
          for (let i = 0; i < stars.length; i++) {
            const st = stars[i];
            st.phase += st.speed * dtScale;
            const tw = 0.45 + 0.55 * Math.sin(st.phase);
            const alpha = isDark
              ? Math.min(0.75, st.baseAlpha * (0.45 + 0.75 * tw))
              : Math.min(0.32, st.baseAlpha * 0.46 * tw);
            ctx.globalAlpha = alpha;
            ctx.fillStyle = isDark ? st.color : starLightColor;
            ctx.beginPath();
            ctx.arc(st.x, st.y, st.r, 0, Math.PI * 2);
            ctx.fill();

            if (st.isGlint && tw > 0.62) {
              const arm = st.r * (2.2 + tw);
              ctx.strokeStyle = isDark ? st.color : starLightColor;
              ctx.beginPath();
              ctx.moveTo(st.x - arm, st.y);
              ctx.lineTo(st.x + arm, st.y);
              ctx.moveTo(st.x, st.y - arm);
              ctx.lineTo(st.x, st.y + arm);
              ctx.stroke();
            }
          }

          // 2. Active diagonal comets (3-segment tapered tail + cached head flare)
          const palette = pickCometPalette(isDark, customAccent);
          ctx.lineCap = 'round';
          for (let i = 0; i < comets.length; i++) {
            const cm = comets[i];
            if (cm.delay > 0) {
              cm.delay -= dt;
              continue;
            }
            cm.x += cm.vx * dt;
            cm.y += cm.vy * dt;

            const dirX = cm.vx / cm.speed;
            const dirY = cm.vy / cm.speed;
            const txFull = cm.x - dirX * cm.tailLen;
            const tyFull = cm.y - dirY * cm.tailLen;
            const txMid = cm.x - dirX * (cm.tailLen * 0.65);
            const tyMid = cm.y - dirY * (cm.tailLen * 0.65);
            const txCore = cm.x - dirX * (cm.tailLen * 0.30);
            const tyCore = cm.y - dirY * (cm.tailLen * 0.30);

            if (txFull < -120 && tyFull > height + 80) {
              comets[i] = createComet(width, height, palette, rand(0.4, 2.2));
              continue;
            }
            if (cm.x < -cm.tailLen - 140 || cm.y > height + cm.tailLen + 100) {
              comets[i] = createComet(width, height, palette, rand(0.4, 2.2));
              continue;
            }

            // Outer soft tail
            ctx.strokeStyle = cm.color;
            ctx.globalAlpha = cm.alpha * (isDark ? 0.24 : 0.18);
            ctx.lineWidth = cm.width * 2.4;
            ctx.beginPath();
            ctx.moveTo(txFull, tyFull);
            ctx.lineTo(cm.x, cm.y);
            ctx.stroke();

            // Mid colored tail
            ctx.globalAlpha = cm.alpha * (isDark ? 0.56 : 0.44);
            ctx.lineWidth = cm.width * 1.2;
            ctx.beginPath();
            ctx.moveTo(txMid, tyMid);
            ctx.lineTo(cm.x, cm.y);
            ctx.stroke();

            // Hot inner core near head
            ctx.strokeStyle = isDark ? '#ffffff' : cm.color;
            ctx.globalAlpha = cm.alpha * (isDark ? 0.90 : 0.70);
            ctx.lineWidth = Math.max(0.9, cm.width * 0.7);
            ctx.beginPath();
            ctx.moveTo(txCore, tyCore);
            ctx.lineTo(cm.x, cm.y);
            ctx.stroke();

            // Cached glowing head sprite
            const headSp = getCometHeadSprite(sprites, isDark, cm.color, cm.rgb);
            ctx.globalAlpha = cm.alpha;
            ctx.drawImage(headSp, cm.x - cm.headR, cm.y - cm.headR, cm.headR * 2, cm.headR * 2);

            // Spawn subtle trailing ember dust behind hero comets
            if (cm.hero && embers.length < 48) {
              cm.emberTimer += dt;
              if (cm.emberTimer >= 0.045) {
                cm.emberTimer = 0;
                embers.push({
                  x: cm.x - dirX * rand(4, 18) + rand(-3, 3),
                  y: cm.y - dirY * rand(4, 18) + rand(-3, 3),
                  vx: rand(-12, 12) - dirX * 14,
                  vy: rand(-8, 16) - dirY * 14,
                  r: rand(0.9, 1.8),
                  life: 1,
                  decay: rand(1.1, 1.9),
                  color: cm.color,
                });
              }
            }
          }

          // 3. Fading ember trail sparkles
          for (let i = embers.length - 1; i >= 0; i--) {
            const em = embers[i];
            em.life -= em.decay * dt;
            if (em.life <= 0) {
              embers.splice(i, 1);
              continue;
            }
            em.x += em.vx * dt;
            em.y += em.vy * dt;
            ctx.globalAlpha = Math.max(0, em.life * (isDark ? 0.65 : 0.48));
            ctx.fillStyle = em.color;
            ctx.beginPath();
            ctx.arc(em.x, em.y, em.r * (0.4 + 0.6 * em.life), 0, Math.PI * 2);
            ctx.fill();
          }
          ctx.globalAlpha = 1;
        }
      }
      rafId = window.requestAnimationFrame(tick);
    };

    const observer = new MutationObserver(() => {
      const next = readThemeFlags();
      const darkChanged = next.isDark !== isDark;
      const accentChanged = next.customAccent !== customAccent;
      const effectChanged = next.effect !== effect;
      isDark = next.isDark;
      customAccent = next.customAccent;
      effect = next.effect;
      if (darkChanged || accentChanged) {
        sprites = buildSprites(isDark, customAccent);
      }
      if (effectChanged || darkChanged || accentChanged) {
        initPool();
      }
      if (effect === 'none') {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
      } else if (!document.hidden && !rafId) {
        lastFrameAt = 0;
        rafId = window.requestAnimationFrame(tick);
      }
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme', 'data-workspace', 'data-ws-effect', 'data-ws-accent'],
    });

    const onVisibilityChange = () => {
      if (document.hidden && rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
        lastFireworkTickAt = 0;
        lastCometTickAt = 0;
      } else if (!document.hidden && effect !== 'none' && !rafId) {
        lastFrameAt = 0;
        rafId = window.requestAnimationFrame(tick);
      }
    };

    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onScroll, { passive: true, capture: true });
    document.addEventListener('visibilitychange', onVisibilityChange);
    if (effect !== 'none') {
      rafId = window.requestAnimationFrame(tick);
    }

    return () => {
      clearTimers();
      if (resizeTimer) window.clearTimeout(resizeTimer);
      observer.disconnect();
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScroll, { capture: true });
      document.removeEventListener('visibilitychange', onVisibilityChange);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [enabled]);

  if (!enabled) return null;
  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 w-full h-full pointer-events-none z-[35] [contain:strict]"
      aria-hidden="true"
    />
  );
}
