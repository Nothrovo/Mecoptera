import { useEffect, useRef } from 'react';

type WorkspaceTheme = 'asoc' | 'soc' | 'poc';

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

interface FireworkRocket {
  x: number;
  y: number;
  tx: number;
  ty: number;
  vx: number;
  vy: number;
  gravity: number;
  color: string;
  innerColor: string;
  sizeTier: 'small' | 'medium' | 'large';
  trail: Array<{ x: number; y: number }>;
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
  tone: number;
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

function readThemeFlags(): { isDark: boolean; ws: WorkspaceTheme } {
  const root = document.documentElement;
  const dsTheme = root.dataset.theme;
  const isDark =
    dsTheme === 'dark' || (dsTheme !== 'light' && window.matchMedia?.('(prefers-color-scheme: dark)').matches);
  const dsWs = root.dataset.workspace;
  const ws: WorkspaceTheme = dsWs === 'soc' || dsWs === 'poc' ? dsWs : 'asoc';
  return { isDark, ws };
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

    let { isDark, ws } = readThemeFlags();
    let width = window.innerWidth;
    let height = window.innerHeight;

    let snowParticles: SnowParticle[] = [];
    let fireflies: FireflyParticle[] = [];
    let rockets: FireworkRocket[] = [];
    let sparks: FireworkSpark[] = [];
    let flashes: FireworkFlash[] = [];
    let stars: StarParticle[] = [];
    let clouds: CloudWisp[] = [];
    let nextFireworkAt = 0;
    let lastFireworkTickAt = 0;
    const companionTimers = new Set<number>();

    const clearTimers = () => {
      companionTimers.forEach((id) => window.clearTimeout(id));
      companionTimers.clear();
    };

    const spawnRocket = (
      targetX?: number,
      targetY?: number,
      forcedSize?: 'small' | 'medium' | 'large',
    ) => {
      if (rockets.length >= 4 || sparks.length >= 240) return;
      const x = targetX ?? rand(width * 0.12, width * 0.88);
      let yEnd = targetY;
      if (yEnd === undefined) {
        const tier = Math.random();
        if (tier < 0.30) {
          yEnd = rand(height * 0.50, height * 0.68);
        } else if (tier < 0.68) {
          yEnd = rand(height * 0.28, height * 0.48);
        } else {
          yEnd = rand(height * 0.10, height * 0.26);
        }
      }
      const sizeTier: 'small' | 'medium' | 'large' =
        forcedSize ?? (Math.random() < 0.34 ? 'small' : Math.random() < 0.68 ? 'medium' : 'large');

      const paletteDark = ['#818cf8', '#fbbf24', '#f472b6', '#38bdf8', '#fb923c', '#c084fc'];
      const paletteLight = ['#4338ca', '#d97706', '#db2777', '#0284c7', '#ea580c', '#7c3aed'];
      const palette = isDark ? paletteDark : paletteLight;
      const colorIdx = Math.floor(Math.random() * palette.length);
      const color = palette[colorIdx];
      const innerColor = palette[(colorIdx + 2) % palette.length];
      const startX = x + rand(-24, 24);
      const dist = Math.max(80, height + 10 - yEnd);
      const climbSec =
        yEnd >= height * 0.49
          ? rand(0.58, 0.72)
          : yEnd >= height * 0.27
            ? rand(0.72, 0.90)
            : rand(0.85, 1.05);
      const gravity = (2 * dist) / (climbSec * climbSec);
      const vy = -(2 * dist) / climbSec;
      const vx = (x - startX) / climbSec;

      rockets.push({
        x: startX,
        y: height + 10,
        tx: x,
        ty: yEnd,
        vx,
        vy,
        gravity,
        color,
        innerColor,
        sizeTier,
        trail: [],
      });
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
      const vpScale = Math.min(1.25, Math.max(0.85, Math.min(width, height) / 860));

      flashes.push({
        x,
        y,
        rgb: hexToRgb(color),
        maxR: (isLarge ? 52 : isSmall ? 28 : 38) * vpScale,
        life: 1,
        decay: 3.4,
      });

      const count = isSmall
        ? 16 + Math.floor(Math.random() * 5)
        : isLarge
          ? 34 + Math.floor(Math.random() * 11)
          : 24 + Math.floor(Math.random() * 7);
      const speedMin = (isSmall ? 60 : isLarge ? 115 : 88) * vpScale;
      const speedMax = (isSmall ? 125 : isLarge ? 225 : 175) * vpScale;
      const scale = isSmall ? rand(0.65, 0.85) : isLarge ? rand(1.45, 1.80) : rand(1.0, 1.25);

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
          decay: isSmall ? rand(0.88, 1.15) : isLarge ? rand(0.60, 0.80) : rand(0.72, 0.95),
          color,
          size: rand(1.1, 1.7) * Math.min(1.35, Math.max(0.85, scale * 0.75)),
          glitter: i % 3 === 0,
          phase: rand(0, Math.PI * 2),
        });
      }

      if (isLarge) {
        const innerCount = 10 + Math.floor(Math.random() * 5);
        for (let i = 0; i < innerCount; i++) {
          const angle = (Math.PI * 2 * i) / innerCount + rand(-0.1, 0.1);
          const speed = rand(48, 98) * vpScale;
          sparks.push({
            x,
            y,
            px: x,
            py: y,
            vx: Math.cos(angle) * speed,
            vy: Math.sin(angle) * speed,
            life: 1,
            decay: rand(0.75, 1.05),
            color: innerColor,
            size: rand(1.0, 1.45),
            glitter: true,
            phase: rand(0, Math.PI * 2),
          });
        }
      }
    };

    const initPool = () => {
      clearTimers();
      lastFireworkTickAt = 0;
      snowParticles = [];
      fireflies = [];
      rockets = [];
      sparks = [];
      flashes = [];
      stars = [];
      clouds = [];

      if (ws === 'asoc') {
        const count = width >= 1280 ? 48 : width >= 768 ? 38 : 28;
        for (let i = 0; i < count; i++) {
          snowParticles.push(createSnowParticle(width, height, true));
        }
      } else if (ws === 'poc') {
        const count = width >= 768 ? 17 : 12;
        for (let i = 0; i < count; i++) {
          fireflies.push(createFireflyParticle(width, height));
        }
      } else if (ws === 'soc') {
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
            tone: i % 3,
          });
        }
        nextFireworkAt = performance.now() + 850;
        spawnRocket(width * 0.76, height * 0.20, 'large');
        spawnRocket(width * 0.24, height * 0.38, 'medium');
      }
    };

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      initPool();
    };

    resize();

    const observer = new MutationObserver(() => {
      const next = readThemeFlags();
      const wsChanged = next.ws !== ws;
      isDark = next.isDark;
      ws = next.ws;
      if (wsChanged) {
        initPool();
      }
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme', 'data-workspace'],
    });

    const drawDendriticCrystal = (p: SnowParticle) => {
      ctx.save();
      ctx.translate(p.x, p.y);
      ctx.rotate(p.rot);
      ctx.strokeStyle = isDark
        ? `rgba(224, 242, 254, ${p.alpha})`
        : `rgba(2, 132, 199, ${p.alpha * 0.85})`;
      ctx.lineWidth = 1.05;
      ctx.lineCap = 'round';
      for (let i = 0; i < 6; i++) {
        ctx.rotate(Math.PI / 3);
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.lineTo(p.r, 0);
        const bPos = p.r * 0.58;
        const bLen = p.r * 0.28;
        ctx.moveTo(bPos, 0);
        ctx.lineTo(bPos + bLen * 0.65, -bLen * 0.65);
        ctx.moveTo(bPos, 0);
        ctx.lineTo(bPos + bLen * 0.65, bLen * 0.65);
        ctx.stroke();
      }
      ctx.restore();
    };

    let rafId = 0;
    let lastFrameAt = 0;
    const FRAME_INTERVAL_MS = 1000 / 30;

    const tick = (now: number) => {
      if (!document.hidden && now - lastFrameAt >= FRAME_INTERVAL_MS) {
        lastFrameAt = now;
        ctx.clearRect(0, 0, width, height);

        if (ws === 'asoc') {
          for (let i = 0; i < snowParticles.length; i++) {
            const p = snowParticles[i];
            p.phase += 0.014;
            p.x += p.vx + Math.sin(p.phase) * p.swayAmp;
            p.y += p.vy;
            p.rot += p.rotSpeed;

            if (p.y > height + 18) {
              snowParticles[i] = createSnowParticle(width, height, false);
              continue;
            }
            if (p.x < -18) p.x = width + 18;
            if (p.x > width + 18) p.x = -18;

            if (p.layer === 'crystal') {
              drawDendriticCrystal(p);
            } else if (p.layer === 'bokeh') {
              const g = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, p.r);
              if (isDark) {
                g.addColorStop(0, `rgba(186, 230, 253, ${p.alpha})`);
                g.addColorStop(1, 'rgba(186, 230, 253, 0)');
              } else {
                g.addColorStop(0, `rgba(255, 255, 255, ${Math.min(0.82, p.alpha + 0.35)})`);
                g.addColorStop(1, 'rgba(186, 230, 253, 0)');
              }
              ctx.fillStyle = g;
              ctx.beginPath();
              ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
              ctx.fill();
            } else {
              ctx.beginPath();
              ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
              ctx.fillStyle = isDark
                ? `rgba(224, 242, 254, ${p.alpha})`
                : `rgba(255, 255, 255, ${Math.min(0.92, p.alpha + 0.25)})`;
              ctx.fill();
              if (!isDark) {
                ctx.strokeStyle = `rgba(2, 132, 199, ${p.alpha * 0.45})`;
                ctx.lineWidth = 0.7;
                ctx.stroke();
              }
            }
          }
        } else if (ws === 'soc') {
          // 1. Soft blurred summer clouds
          for (let i = 0; i < clouds.length; i++) {
            const c = clouds[i];
            c.x += c.vx;
            if (c.x - c.rx > width + 30) c.x = -c.rx - 20;
            if (c.x + c.rx < -30) c.x = width + c.rx + 20;

            ctx.save();
            ctx.translate(c.x, c.y);
            ctx.scale(1, c.ry / c.rx);
            const g = ctx.createRadialGradient(0, 0, 0, 0, 0, c.rx);
            if (isDark) {
              const cColor =
                c.tone === 0
                  ? 'rgba(79, 70, 229, 0.11)'
                  : c.tone === 1
                    ? 'rgba(99, 102, 241, 0.09)'
                    : 'rgba(148, 163, 224, 0.06)';
              const cMid =
                c.tone === 0
                  ? 'rgba(79, 70, 229, 0.05)'
                  : c.tone === 1
                    ? 'rgba(99, 102, 241, 0.035)'
                    : 'rgba(148, 163, 224, 0.025)';
              g.addColorStop(0, cColor);
              g.addColorStop(0.5, cMid);
              g.addColorStop(1, 'rgba(79, 70, 229, 0)');
            } else {
              const lColor = c.tone === 2 ? 'rgba(224, 231, 255, 0.28)' : 'rgba(255, 255, 255, 0.36)';
              const lMid = c.tone === 2 ? 'rgba(224, 231, 255, 0.11)' : 'rgba(255, 255, 255, 0.15)';
              g.addColorStop(0, lColor);
              g.addColorStop(0.52, lMid);
              g.addColorStop(1, 'rgba(255, 255, 255, 0)');
            }
            ctx.fillStyle = g;
            ctx.beginPath();
            ctx.arc(0, 0, c.rx, 0, Math.PI * 2);
            ctx.fill();
            ctx.restore();
          }

          // 2. Twinkling summer night stars
          for (let i = 0; i < stars.length; i++) {
            const st = stars[i];
            st.phase += st.speed;
            const tw = 0.45 + 0.55 * Math.sin(st.phase);
            const alpha = isDark
              ? Math.min(0.78, st.baseAlpha * (0.45 + 0.75 * tw))
              : Math.min(0.38, st.baseAlpha * 0.52 * tw);

            ctx.save();
            ctx.globalAlpha = alpha;
            ctx.fillStyle = isDark ? st.color : '#4f46e5';
            ctx.beginPath();
            ctx.arc(st.x, st.y, st.r, 0, Math.PI * 2);
            ctx.fill();

            if (st.isGlint && tw > 0.55) {
              const arm = st.r * (2.3 + tw * 1.1);
              ctx.strokeStyle = isDark ? st.color : '#6366f1';
              ctx.lineWidth = 0.75;
              ctx.beginPath();
              ctx.moveTo(st.x - arm, st.y);
              ctx.lineTo(st.x + arm, st.y);
              ctx.moveTo(st.x, st.y - arm);
              ctx.lineTo(st.x, st.y + arm);
              ctx.stroke();
            }
            ctx.restore();
          }

          // 3. Festival fireworks (delta-time normalized physics)
          const dt =
            lastFireworkTickAt > 0
              ? Math.min(0.05, Math.max(0.008, (now - lastFireworkTickAt) / 1000))
              : 1 / 30;
          lastFireworkTickAt = now;

          if (now > nextFireworkAt) {
            spawnRocket();
            if (Math.random() < 0.35) {
              const tid = window.setTimeout(() => {
                companionTimers.delete(tid);
                if (ws === 'soc') spawnRocket(undefined, undefined, 'small');
              }, 220);
              companionTimers.add(tid);
            }
            nextFireworkAt = now + rand(850, 1550);
          }

          for (let i = rockets.length - 1; i >= 0; i--) {
            const r = rockets[i];
            r.trail.push({ x: r.x, y: r.y });
            if (r.trail.length > 9) r.trail.shift();
            r.x += r.vx * dt;
            r.y += r.vy * dt;
            r.vy += r.gravity * dt;

            ctx.save();
            ctx.strokeStyle = r.color;
            ctx.globalAlpha = isDark ? 0.56 : 0.48;
            ctx.lineWidth = 1.6;
            ctx.lineCap = 'round';
            ctx.beginPath();
            for (let t = 0; t < r.trail.length; t++) {
              const pt = r.trail[t];
              if (t === 0) ctx.moveTo(pt.x, pt.y);
              else ctx.lineTo(pt.x, pt.y);
            }
            ctx.stroke();
            ctx.restore();

            if (r.y <= r.ty || r.vy >= -42) {
              burstFirework(r.x, r.y, r.color, r.innerColor, r.sizeTier);
              rockets.splice(i, 1);
            }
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
            const g = ctx.createRadialGradient(fl.x, fl.y, 0, fl.x, fl.y, curR);
            const coreA = (isDark ? 0.56 : 0.40) * fl.life;
            const midA = (isDark ? 0.38 : 0.28) * fl.life;
            g.addColorStop(0, `rgba(255, 255, 255, ${coreA})`);
            g.addColorStop(0.38, `rgba(${fl.rgb.r}, ${fl.rgb.g}, ${fl.rgb.b}, ${midA})`);
            g.addColorStop(1, `rgba(${fl.rgb.r}, ${fl.rgb.g}, ${fl.rgb.b}, 0)`);
            ctx.fillStyle = g;
            ctx.beginPath();
            ctx.arc(fl.x, fl.y, curR, 0, Math.PI * 2);
            ctx.fill();
          }

          const sparkDrag = Math.pow(0.26, dt);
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

            const alphaCap = isDark ? 0.78 : 0.66;
            const haloAlpha = isDark ? 0.20 : 0.15;
            const flicker = s.glitter ? 0.74 + 0.26 * Math.sin(now * 0.028 + s.phase) : 1;
            const coreW = s.size * 1.15;

            ctx.save();
            ctx.lineCap = 'round';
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
              ctx.fillStyle = '#ffffff';
              ctx.beginPath();
              ctx.arc(s.x, s.y, coreW * 0.55, 0, Math.PI * 2);
              ctx.fill();
            }
            ctx.restore();
          }
        } else if (ws === 'poc') {
          for (let i = 0; i < fireflies.length; i++) {
            const f = fireflies[i];
            f.angle += rand(-0.14, 0.14);
            f.vx = f.vx * 0.96 + Math.cos(f.angle) * 0.022;
            f.vy = f.vy * 0.96 + Math.sin(f.angle) * 0.018;
            f.x += f.vx;
            f.y += f.vy;
            f.pulsePhase += f.pulseSpeed;

            if (f.x < -20) f.x = width + 20;
            if (f.x > width + 20) f.x = -20;
            if (f.y < -20) f.y = height + 20;
            if (f.y > height + 20) f.y = -20;

            const pulse = 0.12 + 0.88 * Math.pow(0.5 + 0.5 * Math.sin(f.pulsePhase), 2.5);
            const glowAlpha = (isDark ? 0.30 : 0.24) * pulse;
            const g = ctx.createRadialGradient(f.x, f.y, 0, f.x, f.y, f.glowR);
            if (isDark) {
              g.addColorStop(0, `rgba(255, 251, 235, ${Math.min(0.70, glowAlpha * 1.45)})`);
              g.addColorStop(0.38, `rgba(245, 158, 11, ${glowAlpha})`);
              g.addColorStop(1, 'rgba(245, 158, 11, 0)');
            } else {
              g.addColorStop(0, `rgba(217, 119, 6, ${Math.min(0.62, glowAlpha * 1.40)})`);
              g.addColorStop(0.45, `rgba(245, 158, 11, ${glowAlpha * 0.85})`);
              g.addColorStop(1, 'rgba(245, 158, 11, 0)');
            }
            ctx.fillStyle = g;
            ctx.beginPath();
            ctx.arc(f.x, f.y, f.glowR, 0, Math.PI * 2);
            ctx.fill();

            ctx.beginPath();
            ctx.arc(f.x, f.y, f.r * (0.7 + 0.35 * pulse), 0, Math.PI * 2);
            ctx.fillStyle = isDark
              ? `rgba(255, 251, 235, ${0.32 + 0.42 * pulse})`
              : `rgba(180, 83, 9, ${0.30 + 0.38 * pulse})`;
            ctx.fill();
          }
        }
      }
      rafId = window.requestAnimationFrame(tick);
    };

    const onVisibilityChange = () => {
      if (document.hidden && rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      } else if (!document.hidden && !rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    window.addEventListener('resize', resize);
    document.addEventListener('visibilitychange', onVisibilityChange);
    rafId = window.requestAnimationFrame(tick);

    return () => {
      clearTimers();
      observer.disconnect();
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [enabled]);

  if (!enabled) return null;
  return <canvas ref={canvasRef} className="fixed inset-0 w-full h-full pointer-events-none z-[25]" aria-hidden="true" />;
}
