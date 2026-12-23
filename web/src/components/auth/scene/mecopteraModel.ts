import * as THREE from 'three';

export type SceneTheme = 'dark' | 'light';

interface ThemePalette {
  chitinDark: number;
  chitinMid: number;
  chitinLight: number;
  eyeFill: number;
  eyeEmissive: number;
  tailBase: number;
  tailEmissive: number;
  wireframe: number;
  wireframeSoft: number;
  brightNode: number;
  twigTop: number;
  twigBottom: number;
  twigEdge: number;
  radar: number;
  radarMuted: number;
  wingMembrane: string;
  wingMembraneTip: string;
  wingBand: string;
  wingBandSoft: string;
  wingVein: string;
  wingCrossVein: string;
  wingGlow: string;
  hemiSky: number;
  hemiGround: number;
  hemiIntensity: number;
  keyIntensity: number;
  rimIntensity: number;
  rimColor: number;
  fillColor: number;
  fillIntensity: number;
}

export const SCENE_PALETTES: Record<SceneTheme, ThemePalette> = {
  dark: {
    chitinDark: 0x071929,
    chitinMid: 0x103b5e,
    chitinLight: 0x205d87,
    eyeFill: 0x0c2748,
    eyeEmissive: 0x38bdf8,
    tailBase: 0x0369a1,
    tailEmissive: 0x38bdf8,
    wireframe: 0x38bdf8,
    wireframeSoft: 0x0ea5e9,
    brightNode: 0xe0f2fe,
    twigTop: 0x174569,
    twigBottom: 0x061826,
    twigEdge: 0x7dd3fc,
    radar: 0x38bdf8,
    radarMuted: 0x0ea5e9,
    wingMembrane: 'rgba(14, 165, 233, 0.22)',
    wingMembraneTip: 'rgba(56, 189, 248, 0.14)',
    wingBand: 'rgba(4, 18, 32, 0.86)',
    wingBandSoft: 'rgba(8, 36, 62, 0.56)',
    wingVein: 'rgba(125, 211, 252, 0.86)',
    wingCrossVein: 'rgba(186, 230, 253, 0.36)',
    wingGlow: 'rgba(224, 242, 254, 0.95)',
    hemiSky: 0x7dd3fc,
    hemiGround: 0x041322,
    hemiIntensity: 0.72,
    keyIntensity: 1.75,
    rimIntensity: 3.1,
    rimColor: 0x38bdf8,
    fillColor: 0x0284c7,
    fillIntensity: 0.95,
  },
  light: {
    chitinDark: 0x1b4d72,
    chitinMid: 0x62a9d4,
    chitinLight: 0xcce8fa,
    eyeFill: 0x0a2e52,
    eyeEmissive: 0x0ea5e9,
    tailBase: 0x0369a1,
    tailEmissive: 0x0284c7,
    wireframe: 0x0369a1,
    wireframeSoft: 0x0284c7,
    brightNode: 0x0284c7,
    twigTop: 0x9ecbe6,
    twigBottom: 0x2b5f85,
    twigEdge: 0x0369a1,
    radar: 0x0284c7,
    radarMuted: 0x0369a1,
    wingMembrane: 'rgba(14, 165, 233, 0.24)',
    wingMembraneTip: 'rgba(2, 132, 199, 0.16)',
    wingBand: 'rgba(8, 47, 73, 0.72)',
    wingBandSoft: 'rgba(12, 74, 110, 0.40)',
    wingVein: 'rgba(3, 105, 161, 0.85)',
    wingCrossVein: 'rgba(3, 105, 161, 0.34)',
    wingGlow: 'rgba(2, 132, 199, 0.95)',
    hemiSky: 0xf0f9ff,
    hemiGround: 0x7dd3fc,
    hemiIntensity: 1.15,
    keyIntensity: 1.55,
    rimIntensity: 2.0,
    rimColor: 0x0284c7,
    fillColor: 0xbae6fd,
    fillIntensity: 0.9,
  },
};

export const PERCH_POS = new THREE.Vector3(0.08, -0.02, 0);

export interface WingHandle {
  mountPivot: THREE.Group;
  flapPivot: THREE.Group;
  side: 'L' | 'R';
  kind: 'fore' | 'hind';
  baseSplay: number;
  baseDihedral: number;
  baseRoll: number;
}

export interface LegHandle {
  hipPivot: THREE.Group;
  tibiaPivot: THREE.Group;
  hipLocalPos: THREE.Vector3;
  footTargetOnTwig: THREE.Vector3;
  poleDir: THREE.Vector3;
  l1: number;
  l2: number;
  tuckHipQuat: THREE.Quaternion;
  tuckTibiaQuat: THREE.Quaternion;
}

export interface ImpactParticleState {
  positions: Float32Array;
  velocities: Float32Array;
  count: number;
}

export interface MecopteraRig {
  root: THREE.Group;
  flyRoot: THREE.Group;
  bodyGroup: THREE.Group;
  headGroup: THREE.Group;
  tailPivot: THREE.Group;
  tailTipPivot: THREE.Group;
  antennaLeft: THREE.Group;
  antennaRight: THREE.Group;
  wings: WingHandle[];
  legs: LegHandle[];
  veinNodes: Array<{ mesh: THREE.Mesh; phase: number; baseScale: number }>;
  twigPivot: THREE.Group;
  radarGroup: THREE.Group;
  impactGroup: THREE.Group;
  shockwaveRing: THREE.Mesh;
  speedStreaks: THREE.LineSegments;
  impactParticles: THREE.Points;
  impactParticleState: ImpactParticleState;
  hitCollider: THREE.Mesh;
  wingEdgeMaterials: THREE.LineBasicMaterial[];
  updateLegsIK: (ikBlend: number) => void;
  updateSnow: (dt: number, elapsedSec: number) => void;
  applyTheme: (theme: SceneTheme) => void;
  setImpactFlash: (amount: number) => void;
  dispose: () => void;
}

interface LoftStation {
  x: number;
  y: number;
  ry: number;
  rz: number;
}

/**
 * Builds a clean faceted anatomical loft along the X axis with sealed ends.
 */
function buildTaperedLoft(stations: LoftStation[], radialSegs = 10): THREE.BufferGeometry {
  const positions: number[] = [];
  const indices: number[] = [];

  for (let s = 0; s < stations.length; s++) {
    const st = stations[s];
    for (let r = 0; r < radialSegs; r++) {
      const a = (r / radialSegs) * Math.PI * 2;
      const py = st.y + Math.sin(a) * st.ry;
      const pz = Math.cos(a) * st.rz;
      positions.push(st.x, py, pz);
    }
  }

  for (let s = 0; s < stations.length - 1; s++) {
    const rowA = s * radialSegs;
    const rowB = (s + 1) * radialSegs;
    for (let r = 0; r < radialSegs; r++) {
      const rNext = (r + 1) % radialSegs;
      const a = rowA + r;
      const b = rowA + rNext;
      const c = rowB + rNext;
      const d = rowB + r;
      indices.push(a, c, b, a, d, c);
    }
  }

  // Cap front & back ends
  const firstCenterIdx = positions.length / 3;
  const st0 = stations[0];
  positions.push(st0.x, st0.y, 0);
  for (let r = 0; r < radialSegs; r++) {
    const rNext = (r + 1) % radialSegs;
    indices.push(firstCenterIdx, r, rNext);
  }

  const lastCenterIdx = positions.length / 3;
  const stLast = stations[stations.length - 1];
  const lastRow = (stations.length - 1) * radialSegs;
  positions.push(stLast.x, stLast.y, 0);
  for (let r = 0; r < radialSegs; r++) {
    const rNext = (r + 1) % radialSegs;
    indices.push(lastCenterIdx, lastRow + rNext, lastRow + r);
  }

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
  geo.setIndex(indices);
  geo.computeVertexNormals();
  return geo;
}

/**
 * Generates an edge-to-edge procedural CanvasTexture matching normalized 0..1 wing UVs.
 * No empty outer margin or rounded outline here — perimeter wireframe hugs the exact geometry.
 */
function createWingCanvasTexture(theme: SceneTheme, isHind: boolean): THREE.CanvasTexture {
  const p = SCENE_PALETTES[theme];
  const w = 512;
  const h = 160;
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    // Full-bleed translucent glacier membrane (clipped cleanly by exact wing geometry)
    const grad = ctx.createLinearGradient(0, 0, w, 0);
    grad.addColorStop(0, p.wingMembrane);
    grad.addColorStop(0.55, p.wingMembraneTip);
    grad.addColorStop(1, p.wingMembrane);
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, w, h);

    // Subtle costal (leading-edge) tint near v = 1 (canvas top)
    const costalGrad = ctx.createLinearGradient(0, 0, 0, h * 0.35);
    costalGrad.addColorStop(0, p.wingBandSoft);
    costalGrad.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = costalGrad;
    ctx.fillRect(0, 0, w, h * 0.35);

    // Signature Mecoptera dark transverse bands (pita gelap melintang)
    const bands = isHind
      ? [
          { x: 0.28, w: 0.065, skew: 14, color: p.wingBandSoft },
          { x: 0.54, w: 0.115, skew: 18, color: p.wingBand },
          { x: 0.80, w: 0.15, skew: 12, color: p.wingBand },
        ]
      : [
          { x: 0.20, w: 0.055, skew: 10, color: p.wingBandSoft },
          { x: 0.42, w: 0.085, skew: 14, color: p.wingBand },
          { x: 0.64, w: 0.11, skew: 18, color: p.wingBand },
          { x: 0.84, w: 0.15, skew: 12, color: p.wingBand },
        ];

    for (const b of bands) {
      const bx = w * b.x;
      const bw = w * b.w;
      ctx.fillStyle = b.color;
      ctx.beginPath();
      ctx.moveTo(bx, 0);
      ctx.lineTo(bx + bw, 0);
      ctx.lineTo(bx + bw - b.skew, h);
      ctx.lineTo(bx - b.skew * 0.65, h);
      ctx.closePath();
      ctx.fill();
    }

    // Pterostigma mark near leading (costal) edge
    ctx.fillStyle = p.wingBand;
    ctx.fillRect(w * 0.66, 0, w * 0.14, h * 0.18);

    // Longitudinal veins
    ctx.strokeStyle = p.wingVein;
    ctx.lineWidth = 2.0;
    const veinRows = [0.16, 0.34, 0.52, 0.70, 0.86];
    for (const vr of veinRows) {
      ctx.beginPath();
      ctx.moveTo(0, h * (0.48 + (vr - 0.5) * 0.5));
      ctx.bezierCurveTo(w * 0.32, h * vr, w * 0.68, h * (vr * 0.96 + 0.02), w, h * vr);
      ctx.stroke();
    }

    // Fine cross-veins
    ctx.strokeStyle = p.wingCrossVein;
    ctx.lineWidth = 1.25;
    for (let i = 1; i <= 11; i++) {
      const cx = w * (i / 12);
      ctx.beginPath();
      ctx.moveTo(cx, 0);
      ctx.lineTo(cx - 10, h);
      ctx.stroke();
    }

    // Tiny glowing vein junction dots inside texture
    ctx.fillStyle = p.wingGlow;
    const dots = [
      [0.36, 0.34],
      [0.54, 0.52],
      [0.72, 0.32],
      [0.64, 0.70],
    ];
    for (const [dx, dy] of dots) {
      ctx.beginPath();
      ctx.arc(w * dx, h * dy, 2.6, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = 4;
  tex.needsUpdate = true;
  return tex;
}

/**
 * Builds a sleek narrow Mecoptera wing directly in the XZ horizontal plane.
 * Root is at (0,0,0), tip at (+length, 0, 0). Leading edge faces +Z for Left wings and -Z for Right wings.
 */
function buildWingAsset(length: number, width: number, side: 'L' | 'R'): {
  surfaceGeo: THREE.BufferGeometry;
  outlineGeo: THREE.BufferGeometry;
} {
  const shape = new THREE.Shape();
  shape.moveTo(0, 0);
  // Leading (costal) edge (+y in shape -> maps to +Z on L, -Z on R)
  shape.bezierCurveTo(length * 0.22, width * 0.44, length * 0.66, width * 0.56, length * 0.92, width * 0.26);
  // Rounded wing tip
  shape.bezierCurveTo(length * 1.01, width * 0.12, length * 1.01, -width * 0.22, length * 0.89, -width * 0.38);
  // Trailing edge
  shape.bezierCurveTo(length * 0.60, -width * 0.50, length * 0.22, -width * 0.30, 0, -width * 0.08);
  shape.closePath();

  const surfaceGeo = new THREE.ShapeGeometry(shape, 20);
  // Rotate into XZ horizontal plane: (x, y, 0) -> (x, 0, -y), then flip for Left so costal edge faces +Z
  const pos = surfaceGeo.attributes.position as THREE.BufferAttribute;
  const uv = surfaceGeo.attributes.uv as THREE.BufferAttribute;

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (let i = 0; i < pos.count; i++) {
    const x = pos.getX(i);
    const y = pos.getY(i);
    if (x < minX) minX = x;
    if (x > maxX) maxX = x;
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
  }
  const spanX = Math.max(maxX - minX, 0.001);
  const spanY = Math.max(maxY - minY, 0.001);
  const zSign = side === 'L' ? 1 : -1;

  for (let i = 0; i < pos.count; i++) {
    const sx = pos.getX(i);
    const sy = pos.getY(i);
    const u = (sx - minX) / spanX;
    const v = (sy - minY) / spanY; // v = 1 at leading edge
    const camberY = Math.sin(u * Math.PI) * 0.035 + (v - 0.5) * u * 0.02;
    pos.setXYZ(i, sx, camberY, sy * zSign);
    uv.setXY(i, u, v);
  }
  pos.needsUpdate = true;
  uv.needsUpdate = true;
  surfaceGeo.computeVertexNormals();

  // Exact outer perimeter wireframe loop (zero floating halo!)
  const outlinePts = shape.getPoints(36).map((pt) => {
    const u = (pt.x - minX) / spanX;
    const v = (pt.y - minY) / spanY;
    const camberY = Math.sin(u * Math.PI) * 0.035 + (v - 0.5) * u * 0.02 + 0.003;
    return new THREE.Vector3(pt.x, camberY, pt.y * zSign);
  });
  const outlineGeo = new THREE.BufferGeometry().setFromPoints(outlinePts);

  return { surfaceGeo, outlineGeo };
}

function addWireOverlay(
  parent: THREE.Object3D,
  geometry: THREE.BufferGeometry,
  material: THREE.LineBasicMaterial,
  thresholdAngle = 16,
): THREE.LineSegments {
  const edges = new THREE.EdgesGeometry(geometry, thresholdAngle);
  const lines = new THREE.LineSegments(edges, material);
  lines.scale.setScalar(1.005);
  parent.add(lines);
  return lines;
}

const DOWN = new THREE.Vector3(0, -1, 0);

function createSnowflakeTexture(): THREE.CanvasTexture {
  const size = 64;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const c = size / 2;
    const grad = ctx.createRadialGradient(c, c, 0, c, c, c);
    grad.addColorStop(0, 'rgba(255, 255, 255, 1)');
    grad.addColorStop(0.38, 'rgba(240, 249, 255, 0.94)');
    grad.addColorStop(0.68, 'rgba(186, 230, 253, 0.42)');
    grad.addColorStop(1, 'rgba(186, 230, 253, 0)');
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.arc(c, c, c, 0, Math.PI * 2);
    ctx.fill();
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

export function buildMecopteraRig(initialTheme: SceneTheme): MecopteraRig {
  const disposables: Array<{ dispose: () => void }> = [];
  const track = <T extends { dispose: () => void }>(item: T): T => {
    disposables.push(item);
    return item;
  };

  const pal = SCENE_PALETTES[initialTheme];
  const root = new THREE.Group();

  // --- Rich Multi-Tone Glacier Sky Materials ---
  const chitinDarkMat = track(
    new THREE.MeshStandardMaterial({
      color: pal.chitinDark,
      flatShading: true,
      roughness: 0.30,
      metalness: 0.52,
    }),
  );
  const chitinMidMat = track(
    new THREE.MeshStandardMaterial({
      color: pal.chitinMid,
      flatShading: true,
      roughness: 0.28,
      metalness: 0.56,
      emissive: pal.wireframe,
      emissiveIntensity: 0.08,
    }),
  );
  const chitinLightMat = track(
    new THREE.MeshStandardMaterial({
      color: pal.chitinLight,
      flatShading: true,
      roughness: 0.26,
      metalness: 0.48,
      emissive: pal.wireframe,
      emissiveIntensity: 0.14,
    }),
  );
  const eyeMat = track(
    new THREE.MeshStandardMaterial({
      color: pal.eyeFill,
      flatShading: true,
      roughness: 0.14,
      metalness: 0.85,
      emissive: pal.eyeEmissive,
      emissiveIntensity: 0.24,
    }),
  );
  const tailMat = track(
    new THREE.MeshStandardMaterial({
      color: pal.tailBase,
      flatShading: true,
      roughness: 0.24,
      metalness: 0.58,
      emissive: pal.tailEmissive,
      emissiveIntensity: 0.32,
    }),
  );
  const wireMat = track(
    new THREE.LineBasicMaterial({
      color: pal.wireframe,
      transparent: true,
      opacity: 0.86,
    }),
  );
  const wireSoftMat = track(
    new THREE.LineBasicMaterial({
      color: pal.wireframeSoft,
      transparent: true,
      opacity: 0.55,
    }),
  );
  const legLineMat = track(
    new THREE.LineBasicMaterial({
      color: pal.brightNode,
      transparent: true,
      opacity: 0.72,
    }),
  );
  const nodeMat = track(
    new THREE.MeshBasicMaterial({
      color: pal.brightNode,
      transparent: true,
      opacity: 0.94,
    }),
  );
  const twigMat = track(
    new THREE.MeshStandardMaterial({
      vertexColors: true,
      flatShading: true,
      roughness: 0.62,
      metalness: 0.22,
    }),
  );
  const twigEdgeMat = track(
    new THREE.LineBasicMaterial({
      color: pal.twigEdge,
      transparent: true,
      opacity: 0.45,
    }),
  );
  const radarMat = track(
    new THREE.LineBasicMaterial({
      color: pal.radar,
      transparent: true,
      opacity: 0.30,
    }),
  );
  const radarMutedMat = track(
    new THREE.LineBasicMaterial({
      color: pal.radarMuted,
      transparent: true,
      opacity: 0.18,
    }),
  );

  let foreWingTex = createWingCanvasTexture(initialTheme, false);
  let hindWingTex = createWingCanvasTexture(initialTheme, true);
  const foreWingMat = track(
    new THREE.MeshBasicMaterial({
      map: foreWingTex,
      transparent: true,
      side: THREE.DoubleSide,
      depthWrite: false,
      opacity: 0.94,
    }),
  );
  const hindWingMat = track(
    new THREE.MeshBasicMaterial({
      map: hindWingTex,
      transparent: true,
      side: THREE.DoubleSide,
      depthWrite: false,
      opacity: 0.88,
    }),
  );
  const wingEdgeMaterials: THREE.LineBasicMaterial[] = [];
  const makeWingEdgeMat = (op: number) => {
    const m = track(
      new THREE.LineBasicMaterial({
        color: pal.wireframe,
        transparent: true,
        opacity: op,
      }),
    );
    wingEdgeMaterials.push(m);
    return m;
  };

  // --- 1. 3D Radar Reticle Floor ---
  const radarGroup = new THREE.Group();
  radarGroup.position.set(0, -1.28, 0);
  root.add(radarGroup);

  const makeRingLoop = (radius: number, segs: number, mat: THREE.LineBasicMaterial) => {
    const pts: THREE.Vector3[] = [];
    for (let i = 0; i < segs; i++) {
      const a = (i / segs) * Math.PI * 2;
      pts.push(new THREE.Vector3(Math.cos(a) * radius, 0, Math.sin(a) * radius));
    }
    const geo = track(new THREE.BufferGeometry().setFromPoints(pts));
    return new THREE.LineLoop(geo, mat);
  };
  radarGroup.add(makeRingLoop(3.15, 96, radarMutedMat));
  radarGroup.add(makeRingLoop(2.35, 72, radarMat));
  radarGroup.add(makeRingLoop(1.42, 64, radarMutedMat));

  const tickPositions: number[] = [];
  for (let i = 0; i < 48; i++) {
    const a = (i / 48) * Math.PI * 2;
    const isMajor = i % 6 === 0;
    const r0 = isMajor ? 2.18 : 2.27;
    const r1 = isMajor ? 2.48 : 2.41;
    tickPositions.push(Math.cos(a) * r0, 0, Math.sin(a) * r0, Math.cos(a) * r1, 0, Math.sin(a) * r1);
  }
  const tickGeo = track(new THREE.BufferGeometry());
  tickGeo.setAttribute('position', new THREE.Float32BufferAttribute(tickPositions, 3));
  radarGroup.add(new THREE.LineSegments(tickGeo, radarMat));

  // --- 2. Sculpted Low-Poly Geometric Twig (Clear Perch Zone for Exact Foot Contact) ---
  const twigPivot = new THREE.Group();
  twigPivot.position.set(-2.0, -0.78, 0);
  root.add(twigPivot);

  const mainBranchCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(-0.45, -0.28, 0.04),
    new THREE.Vector3(0.65, 0.02, 0.02),
    new THREE.Vector3(1.65, 0.08, 0.0),
    new THREE.Vector3(2.55, 0.12, 0.0),
    new THREE.Vector3(3.65, 0.24, -0.04),
  ]);
  const branchRadiusAt = (u: number) => 0.092 * (1.0 - u * 0.56);

  // Build vertex-colored tapered twig tube (darker underside, frost-lit upper bark)
  const mainBranchGeo = track(new THREE.TubeGeometry(mainBranchCurve, 22, 1.0, 8, false));
  const paintTwigVertexColors = (geo: THREE.BufferGeometry, topHex: number, botHex: number) => {
    const p = geo.attributes.position as THREE.BufferAttribute;
    const n = geo.attributes.normal as THREE.BufferAttribute;
    const colors = new Float32Array(p.count * 3);
    const cTop = new THREE.Color(topHex);
    const cBot = new THREE.Color(botHex);
    const tmp = new THREE.Color();
    for (let i = 0; i < p.count; i++) {
      const upMix = THREE.MathUtils.clamp((n.getY(i) + 0.7) / 1.4, 0, 1);
      tmp.copy(cBot).lerp(cTop, upMix);
      colors[i * 3] = tmp.r;
      colors[i * 3 + 1] = tmp.g;
      colors[i * 3 + 2] = tmp.b;
    }
    geo.setAttribute('color', new THREE.BufferAttribute(colors, 3));
  };

  {
    const bPos = mainBranchGeo.attributes.position as THREE.BufferAttribute;
    const radialSegs = 8;
    const tubularSegs = 22;
    for (let i = 0; i <= tubularSegs; i++) {
      const u = i / tubularSegs;
      const center = mainBranchCurve.getPointAt(u);
      const rad = branchRadiusAt(u);
      for (let j = 0; j <= radialSegs; j++) {
        const idx = i * (radialSegs + 1) + j;
        const ox = bPos.getX(idx) - center.x;
        const oy = bPos.getY(idx) - center.y;
        const oz = bPos.getZ(idx) - center.z;
        const len = Math.hypot(ox, oy, oz) || 1;
        bPos.setXYZ(
          idx,
          center.x + (ox / len) * rad,
          center.y + (oy / len) * rad,
          center.z + (oz / len) * rad,
        );
      }
    }
    bPos.needsUpdate = true;
    mainBranchGeo.computeVertexNormals();
    paintTwigVertexColors(mainBranchGeo, pal.twigTop, pal.twigBottom);
  }
  const mainBranchMesh = new THREE.Mesh(mainBranchGeo, twigMat);
  addWireOverlay(mainBranchMesh, mainBranchGeo, twigEdgeMat, 18);
  twigPivot.add(mainBranchMesh);

  // Subtle side shoots placed cleanly OUTSIDE the foot-perch zone (u = 0.16 and u = 0.86)
  const makeSideShoot = (pts: THREE.Vector3[], baseR: number) => {
    const curve = new THREE.CatmullRomCurve3(pts);
    const geo = track(new THREE.TubeGeometry(curve, 8, 1.0, 6, false));
    const p = geo.attributes.position as THREE.BufferAttribute;
    for (let i = 0; i <= 8; i++) {
      const u = i / 8;
      const c = curve.getPointAt(u);
      const r = baseR * (1 - u * 0.72);
      for (let j = 0; j <= 6; j++) {
        const idx = i * 7 + j;
        const ox = p.getX(idx) - c.x;
        const oy = p.getY(idx) - c.y;
        const oz = p.getZ(idx) - c.z;
        const len = Math.hypot(ox, oy, oz) || 1;
        p.setXYZ(idx, c.x + (ox / len) * r, c.y + (oy / len) * r, c.z + (oz / len) * r);
      }
    }
    p.needsUpdate = true;
    geo.computeVertexNormals();
    paintTwigVertexColors(geo, pal.twigTop, pal.twigBottom);
    const m = new THREE.Mesh(geo, twigMat);
    addWireOverlay(m, geo, twigEdgeMat, 20);
    twigPivot.add(m);
    return geo;
  };
  const shoot1Geo = makeSideShoot([
    mainBranchCurve.getPointAt(0.15),
    new THREE.Vector3(0.45, 0.20, -0.30),
    new THREE.Vector3(0.72, 0.36, -0.52),
  ], 0.036);
  const shoot2Geo = makeSideShoot([
    mainBranchCurve.getPointAt(0.86),
    new THREE.Vector3(3.26, 0.04, 0.26),
    new THREE.Vector3(3.55, -0.04, 0.44),
  ], 0.028);

  // Exact branch surface contact helper (in twigPivot local space)
  const twigSurfacePointLocal = (u: number, sideSign: 1 | -1): THREE.Vector3 => {
    const c = mainBranchCurve.getPointAt(u);
    const r = branchRadiusAt(u);
    return new THREE.Vector3(c.x, c.y + r * 0.90, c.z + sideSign * r * 0.50);
  };

  // --- 3. Sculpted Mecoptera Scorpionfly Assembly ---
  const flyRoot = new THREE.Group();
  flyRoot.position.copy(PERCH_POS);
  root.add(flyRoot);

  const bodyGroup = new THREE.Group();
  flyRoot.add(bodyGroup);

  // Forgiving invisible hit collider
  const hitGeo = track(new THREE.BoxGeometry(3.2, 1.8, 2.8));
  const hitMat = track(
    new THREE.MeshBasicMaterial({ transparent: true, opacity: 0, depthWrite: false }),
  );
  const hitCollider = new THREE.Mesh(hitGeo, hitMat);
  hitCollider.position.set(-0.25, 0.28, 0);
  hitCollider.name = 'mecoptera-hitbox';
  flyRoot.add(hitCollider);

  // Sculpted Lofted Thorax (high-arched mesothorax + pinched waist + pronotum collar)
  const thoraxGeo = track(
    buildTaperedLoft(
      [
        { x: -0.14, y: 0.02, ry: 0.095, rz: 0.088 },
        { x: -0.02, y: 0.05, ry: 0.145, rz: 0.135 },
        { x: 0.12, y: 0.10, ry: 0.195, rz: 0.165 },
        { x: 0.26, y: 0.11, ry: 0.205, rz: 0.172 },
        { x: 0.39, y: 0.08, ry: 0.160, rz: 0.145 },
        { x: 0.48, y: 0.08, ry: 0.112, rz: 0.110 },
      ],
      10,
    ),
  );
  const thoraxMesh = new THREE.Mesh(thoraxGeo, chitinMidMat);
  addWireOverlay(thoraxMesh, thoraxGeo, wireMat, 18);
  bodyGroup.add(thoraxMesh);

  // Dark dorsal thoracic armor plates (multi-tone contrast)
  const dorsalPlateGeo = track(
    buildTaperedLoft(
      [
        { x: 0.02, y: 0.16, ry: 0.06, rz: 0.095 },
        { x: 0.22, y: 0.22, ry: 0.085, rz: 0.135 },
        { x: 0.38, y: 0.16, ry: 0.05, rz: 0.085 },
      ],
      6,
    ),
  );
  const dorsalPlate = new THREE.Mesh(dorsalPlateGeo, chitinDarkMat);
  addWireOverlay(dorsalPlate, dorsalPlateGeo, wireMat, 15);
  bodyGroup.add(dorsalPlate);

  // Ventral sternum keel plate (dark chitin underbody)
  const sternumGeo = track(
    buildTaperedLoft(
      [
        { x: -0.06, y: -0.02, ry: 0.055, rz: 0.095 },
        { x: 0.18, y: -0.04, ry: 0.085, rz: 0.135 },
        { x: 0.40, y: -0.01, ry: 0.06, rz: 0.095 },
      ],
      6,
    ),
  );
  const sternumMesh = new THREE.Mesh(sternumGeo, chitinDarkMat);
  addWireOverlay(sternumMesh, sternumGeo, wireSoftMat, 16);
  bodyGroup.add(sternumMesh);

  // Sculpted Head Group
  const headGroup = new THREE.Group();
  headGroup.position.set(0.55, 0.14, 0);
  bodyGroup.add(headGroup);

  const headGeo = track(
    buildTaperedLoft(
      [
        { x: -0.08, y: -0.01, ry: 0.085, rz: 0.085 },
        { x: 0.0, y: 0.02, ry: 0.135, rz: 0.132 },
        { x: 0.09, y: -0.02, ry: 0.105, rz: 0.102 },
        { x: 0.15, y: -0.07, ry: 0.055, rz: 0.055 },
      ],
      10,
    ),
  );
  const headMesh = new THREE.Mesh(headGeo, chitinMidMat);
  addWireOverlay(headMesh, headGeo, wireMat, 18);
  headGroup.add(headMesh);

  // Glossy contoured compound eyes
  const eyeGeo = track(new THREE.IcosahedronGeometry(0.084, 1));
  for (const side of [-1, 1]) {
    const eye = new THREE.Mesh(eyeGeo, eyeMat);
    eye.position.set(0.05, 0.04, side * 0.112);
    eye.scale.set(0.95, 1.18, 0.72);
    headGroup.add(eye);
  }

  // Slender tapered downward rostrum (beak) with dorsal chitin ridge
  const rostrumGeo = track(new THREE.CylinderGeometry(0.048, 0.016, 0.56, 7, 1));
  const rostrumMesh = new THREE.Mesh(rostrumGeo, chitinDarkMat);
  rostrumMesh.position.set(0.11, -0.32, 0);
  rostrumMesh.rotation.z = 0.24;
  addWireOverlay(rostrumMesh, rostrumGeo, wireMat, 14);
  headGroup.add(rostrumMesh);

  const rostrumRidgeGeo = track(new THREE.CylinderGeometry(0.022, 0.008, 0.50, 4, 1));
  const rostrumRidge = new THREE.Mesh(rostrumRidgeGeo, chitinLightMat);
  rostrumRidge.position.set(0.14, -0.30, 0);
  rostrumRidge.rotation.z = 0.24;
  headGroup.add(rostrumRidge);

  const tinyNodeGeo = track(new THREE.SphereGeometry(0.020, 8, 8));
  const rostrumTip = new THREE.Mesh(tinyNodeGeo, nodeMat);
  rostrumTip.scale.setScalar(0.8);
  rostrumTip.position.set(0.18, -0.58, 0);
  headGroup.add(rostrumTip);

  // Graceful Twin Long Antennae (slightly tighter arc so tips stay cleanly inside frame)
  const makeAntenna = (zDir: number) => {
    const pivot = new THREE.Group();
    pivot.position.set(0.08, 0.11, zDir * 0.052);
    const curve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(0, 0, 0),
      new THREE.Vector3(0.20, 0.28, zDir * 0.14),
      new THREE.Vector3(0.52, 0.45, zDir * 0.30),
      new THREE.Vector3(0.88, 0.46, zDir * 0.44),
      new THREE.Vector3(1.18, 0.34, zDir * 0.50),
    ]);
    const geo = track(new THREE.TubeGeometry(curve, 22, 0.011, 5, false));
    pivot.add(new THREE.Mesh(geo, chitinMidMat));
    const lineGeo = track(new THREE.BufferGeometry().setFromPoints(curve.getPoints(22)));
    pivot.add(new THREE.Line(lineGeo, wireMat));
    const tip = new THREE.Mesh(tinyNodeGeo, nodeMat);
    tip.scale.setScalar(0.65);
    tip.position.copy(curve.getPoint(1));
    pivot.add(tip);
    return pivot;
  };
  const antennaLeft = makeAntenna(1);
  const antennaRight = makeAntenna(-1);
  headGroup.add(antennaLeft, antennaRight);

  // --- 4. Sculpted Banded Abdomen (5 tapered overlapping segments) + Male Scorpion Tail ---
  const abSegments = [
    { x: -0.22, y: 0.02, ry1: 0.112, ry2: 0.098, len: 0.24, rz: 0.10 },
    { x: -0.43, y: 0.00, ry1: 0.102, ry2: 0.088, len: 0.24, rz: 0.04 },
    { x: -0.63, y: 0.00, ry1: 0.092, ry2: 0.078, len: 0.23, rz: -0.08 },
    { x: -0.82, y: 0.03, ry1: 0.082, ry2: 0.068, len: 0.22, rz: -0.26 },
    { x: -0.98, y: 0.10, ry1: 0.072, ry2: 0.058, len: 0.20, rz: -0.52 },
  ];
  for (let i = 0; i < abSegments.length; i++) {
    const s = abSegments[i];
    const segGeo = track(
      buildTaperedLoft(
        [
          { x: -s.len * 0.5, y: 0, ry: s.ry2, rz: s.ry2 * 0.92 },
          { x: 0, y: 0, ry: (s.ry1 + s.ry2) * 0.54, rz: (s.ry1 + s.ry2) * 0.50 },
          { x: s.len * 0.5, y: 0, ry: s.ry1, rz: s.ry1 * 0.92 },
        ],
        10,
      ),
    );
    const mat = i % 2 === 0 ? chitinLightMat : chitinDarkMat;
    const seg = new THREE.Mesh(segGeo, mat);
    seg.position.set(s.x, s.y, 0);
    seg.rotation.z = s.rz;
    addWireOverlay(seg, segGeo, wireSoftMat, 18);
    bodyGroup.add(seg);
  }

  // Articulated upturned male scorpion tail (tapered faceted tube + LatheGeometry pear bulb + twin claspers)
  const tailPivot = new THREE.Group();
  tailPivot.position.set(-1.05, 0.16, 0);
  bodyGroup.add(tailPivot);

  const tailCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(0, 0, 0),
    new THREE.Vector3(-0.20, 0.18, 0),
    new THREE.Vector3(-0.29, 0.48, 0),
    new THREE.Vector3(-0.15, 0.74, 0),
    new THREE.Vector3(0.08, 0.80, 0),
  ]);
  const tailGeo = track(new THREE.TubeGeometry(tailCurve, 16, 1.0, 8, false));
  {
    const tp = tailGeo.attributes.position as THREE.BufferAttribute;
    for (let i = 0; i <= 16; i++) {
      const u = i / 16;
      const c = tailCurve.getPointAt(u);
      const r = THREE.MathUtils.lerp(0.056, 0.042, u);
      for (let j = 0; j <= 8; j++) {
        const idx = i * 9 + j;
        const ox = tp.getX(idx) - c.x;
        const oy = tp.getY(idx) - c.y;
        const oz = tp.getZ(idx) - c.z;
        const len = Math.hypot(ox, oy, oz) || 1;
        tp.setXYZ(idx, c.x + (ox / len) * r, c.y + (oy / len) * r, c.z + (oz / len) * r);
      }
    }
    tp.needsUpdate = true;
    tailGeo.computeVertexNormals();
  }
  const tailTube = new THREE.Mesh(tailGeo, tailMat);
  addWireOverlay(tailTube, tailGeo, wireMat, 18);
  tailPivot.add(tailTube);

  // Sculpted pear-shaped male epandrium genital bulb (LatheGeometry, 10 radial facets)
  const tailTipPivot = new THREE.Group();
  tailTipPivot.position.set(0.08, 0.80, 0);
  tailPivot.add(tailTipPivot);

  const bulbProfile = [
    new THREE.Vector2(0.01, -0.17),
    new THREE.Vector2(0.075, -0.14),
    new THREE.Vector2(0.118, -0.05),
    new THREE.Vector2(0.125, 0.04),
    new THREE.Vector2(0.095, 0.12),
    new THREE.Vector2(0.042, 0.16),
    new THREE.Vector2(0.01, 0.17),
  ];
  const bulbGeo = track(new THREE.LatheGeometry(bulbProfile, 10));
  bulbGeo.rotateZ(-Math.PI / 2 - 0.18);
  const bulbMesh = new THREE.Mesh(bulbGeo, tailMat);
  bulbMesh.position.set(0.12, -0.01, 0);
  addWireOverlay(bulbMesh, bulbGeo, wireMat, 16);
  tailTipPivot.add(bulbMesh);

  // Twin curved pincer clasper tips
  for (const side of [-1, 1]) {
    const cCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(0.24, -0.02, side * 0.036),
      new THREE.Vector3(0.35, -0.05, side * 0.045),
      new THREE.Vector3(0.41, -0.11, side * 0.016),
    ]);
    const cGeo = track(new THREE.TubeGeometry(cCurve, 8, 0.015, 5, false));
    const clasper = new THREE.Mesh(cGeo, chitinLightMat);
    addWireOverlay(clasper, cGeo, wireMat, 18);
    tailTipPivot.add(clasper);
  }

  const tailNode = new THREE.Mesh(tinyNodeGeo, nodeMat);
  tailNode.scale.setScalar(1.0);
  tailNode.position.set(0.15, 0.02, 0.12);
  tailTipPivot.add(tailNode);

  // --- 5. Four Anatomically Splayed, Mirror-Symmetric Narrow Banded Wings ---
  const veinNodes: Array<{ mesh: THREE.Mesh; phase: number; baseScale: number }> = [
    { mesh: tailNode, phase: 2.2, baseScale: 1.0 },
  ];
  const wings: WingHandle[] = [];

  const wingConfigs: Array<{
    side: 'L' | 'R';
    kind: 'fore' | 'hind';
    pos: [number, number, number];
    length: number;
    width: number;
    splay: number;
    dihedral: number;
    roll: number;
  }> = [
    // Forewings: higher, slightly wider splay (~49°), clean upward dihedral (+14°)
    { side: 'L', kind: 'fore', pos: [0.24, 0.22, 0.15], length: 2.18, width: 0.46, splay: 0.86, dihedral: 0.24, roll: 0.12 },
    { side: 'R', kind: 'fore', pos: [0.24, 0.22, -0.15], length: 2.18, width: 0.46, splay: 0.86, dihedral: 0.24, roll: 0.12 },
    // Hindwings: slightly narrower splay (~36°), gentle upward dihedral (+6°) — clears abdomen, tail & twig completely!
    { side: 'L', kind: 'hind', pos: [0.02, 0.17, 0.14], length: 1.90, width: 0.42, splay: 0.62, dihedral: 0.10, roll: 0.07 },
    { side: 'R', kind: 'hind', pos: [0.02, 0.17, -0.14], length: 1.90, width: 0.42, splay: 0.62, dihedral: 0.10, roll: 0.07 },
  ];

  for (let idx = 0; idx < wingConfigs.length; idx++) {
    const wc = wingConfigs[idx];
    const mountPivot = new THREE.Group();
    mountPivot.position.set(...wc.pos);
    // Left (+Z): -(PI - splay) points +X backward & +Z outward. Right (-Z): +(PI - splay) mirrors cleanly!
    mountPivot.rotation.y = wc.side === 'L' ? -(Math.PI - wc.splay) : Math.PI - wc.splay;

    const flapPivot = new THREE.Group();
    // +Z always lifts wingtip UP on both L and R because wing extends along local +X
    flapPivot.rotation.z = wc.dihedral;
    // Slight leading-edge pitch up on both sides
    flapPivot.rotation.x = wc.side === 'L' ? -wc.roll : wc.roll;
    mountPivot.add(flapPivot);

    const { surfaceGeo, outlineGeo } = buildWingAsset(wc.length, wc.width, wc.side);
    track(surfaceGeo);
    track(outlineGeo);

    const wingMat = wc.kind === 'fore' ? foreWingMat : hindWingMat;
    const wingMesh = new THREE.Mesh(surfaceGeo, wingMat);
    flapPivot.add(wingMesh);

    const edgeMat = makeWingEdgeMat(wc.kind === 'fore' ? 0.90 : 0.78);
    flapPivot.add(new THREE.LineLoop(outlineGeo, edgeMat));

    // Glowing vein junction nodes tucked tightly onto wing surface
    const zSign = wc.side === 'L' ? 1 : -1;
    const nodeFracs: Array<[number, number]> =
      wc.kind === 'fore'
        ? [
            [0.80, 0.03],
            [1.34, 0.04],
            [1.82, -0.02],
          ]
        : [
            [0.68, 0.02],
            [1.26, 0.01],
          ];
    for (let n = 0; n < nodeFracs.length; n++) {
      const [nx, nz] = nodeFracs[n];
      const u = nx / wc.length;
      const dot = new THREE.Mesh(tinyNodeGeo, nodeMat);
      dot.position.set(nx, Math.sin(u * Math.PI) * 0.035 + 0.014, nz * zSign);
      dot.scale.setScalar(0.85);
      flapPivot.add(dot);
      veinNodes.push({
        mesh: dot,
        phase: idx * 1.15 + n * 0.9,
        baseScale: 0.85,
      });
    }

    bodyGroup.add(mountPivot);
    wings.push({
      mountPivot,
      flapPivot,
      side: wc.side,
      kind: wc.kind,
      baseSplay: wc.splay,
      baseDihedral: wc.dihedral,
      baseRoll: wc.roll,
    });
  }

  // --- 6. Six Jointed Insect Legs with Analytical 2-Bone IK ---
  const legs: LegHandle[] = [];
  const legSpecs: Array<{
    side: 1 | -1;
    hip: [number, number, number];
    branchU: number;
    l1: number;
    l2: number;
    pole: [number, number, number];
  }> = [
    // Front pair
    { side: 1, hip: [0.34, -0.02, 0.12], branchU: 0.68, l1: 0.44, l2: 0.56, pole: [0.38, 0.92, 0.72] },
    { side: -1, hip: [0.34, -0.02, -0.12], branchU: 0.68, l1: 0.44, l2: 0.56, pole: [0.38, 0.92, -0.72] },
    // Middle pair
    { side: 1, hip: [0.14, -0.04, 0.13], branchU: 0.55, l1: 0.46, l2: 0.58, pole: [0.05, 0.95, 0.88] },
    { side: -1, hip: [0.14, -0.04, -0.13], branchU: 0.55, l1: 0.46, l2: 0.58, pole: [0.05, 0.95, -0.88] },
    // Hind pair
    { side: 1, hip: [-0.06, -0.03, 0.11], branchU: 0.41, l1: 0.49, l2: 0.64, pole: [-0.36, 0.90, 0.78] },
    { side: -1, hip: [-0.06, -0.03, -0.11], branchU: 0.41, l1: 0.49, l2: 0.64, pole: [-0.36, 0.90, -0.78] },
  ];

  const jointGeo = track(new THREE.SphereGeometry(0.017, 6, 6));
  const clawGeo = track(new THREE.ConeGeometry(0.014, 0.05, 5));
  clawGeo.rotateX(Math.PI);

  for (const ls of legSpecs) {
    const hipPivot = new THREE.Group();
    const hipLocalPos = new THREE.Vector3(...ls.hip);
    hipPivot.position.copy(hipLocalPos);

    const fGeo = track(new THREE.CylinderGeometry(0.017, 0.012, ls.l1, 5));
    const fMesh = new THREE.Mesh(fGeo, chitinMidMat);
    fMesh.position.y = -ls.l1 * 0.5;
    hipPivot.add(fMesh);

    const fLineGeo = track(
      new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(0, -ls.l1, 0),
      ]),
    );
    hipPivot.add(new THREE.Line(fLineGeo, legLineMat));

    const kneeDot = new THREE.Mesh(jointGeo, nodeMat);
    kneeDot.position.set(0, -ls.l1, 0);
    hipPivot.add(kneeDot);

    const tibiaPivot = new THREE.Group();
    tibiaPivot.position.set(0, -ls.l1, 0);

    const tGeo = track(new THREE.CylinderGeometry(0.011, 0.006, ls.l2, 5));
    const tMesh = new THREE.Mesh(tGeo, chitinDarkMat);
    tMesh.position.y = -ls.l2 * 0.5;
    tibiaPivot.add(tMesh);

    const tLineGeo = track(
      new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(0, -ls.l2, 0),
      ]),
    );
    tibiaPivot.add(new THREE.Line(tLineGeo, legLineMat));

    const claw = new THREE.Mesh(clawGeo, chitinLightMat);
    claw.position.set(0, -ls.l2, 0);
    tibiaPivot.add(claw);

    hipPivot.add(tibiaPivot);
    bodyGroup.add(hipPivot);

    // Precompute streamlined tucked flight quaternions
    const tuckFemurDir = new THREE.Vector3(-0.78, -0.52, ls.side * 0.34).normalize();
    const tuckTibiaDirInBody = new THREE.Vector3(-0.92, -0.28, ls.side * 0.16).normalize();
    const tuckHipQuat = new THREE.Quaternion().setFromUnitVectors(DOWN, tuckFemurDir);
    const tuckTibiaLocal = tuckTibiaDirInBody.clone().applyQuaternion(tuckHipQuat.clone().invert()).normalize();
    const tuckTibiaQuat = new THREE.Quaternion().setFromUnitVectors(DOWN, tuckTibiaLocal);

    legs.push({
      hipPivot,
      tibiaPivot,
      hipLocalPos,
      footTargetOnTwig: twigSurfacePointLocal(ls.branchU, ls.side),
      poleDir: new THREE.Vector3(...ls.pole).normalize(),
      l1: ls.l1,
      l2: ls.l2,
      tuckHipQuat,
      tuckTibiaQuat,
    });
  }

  // Scratch vectors/quaternions for zero-GC real-time 2-bone IK solver
  const ikFootWorld = new THREE.Vector3();
  const ikFootInBody = new THREE.Vector3();
  const ikToFoot = new THREE.Vector3();
  const ikDir = new THREE.Vector3();
  const ikBendAxis = new THREE.Vector3();
  const ikPerp = new THREE.Vector3();
  const ikKnee = new THREE.Vector3();
  const ikFemurDir = new THREE.Vector3();
  const ikTibiaDir = new THREE.Vector3();
  const ikHipQuat = new THREE.Quaternion();
  const ikHipInv = new THREE.Quaternion();
  const ikTibiaQuat = new THREE.Quaternion();

  const updateLegsIK = (ikBlend: number) => {
    const b = THREE.MathUtils.clamp(ikBlend, 0, 1);
    root.updateMatrixWorld(true);

    for (const leg of legs) {
      if (b <= 0.001) {
        leg.hipPivot.quaternion.copy(leg.tuckHipQuat);
        leg.tibiaPivot.quaternion.copy(leg.tuckTibiaQuat);
        continue;
      }

      // Convert exact twig surface anchor -> world -> bodyGroup local space
      ikFootWorld.copy(leg.footTargetOnTwig);
      twigPivot.localToWorld(ikFootWorld);
      ikFootInBody.copy(ikFootWorld);
      bodyGroup.worldToLocal(ikFootInBody);

      ikToFoot.subVectors(ikFootInBody, leg.hipLocalPos);
      const rawDist = ikToFoot.length();
      const maxReach = (leg.l1 + leg.l2) * 0.985;
      const minReach = Math.abs(leg.l2 - leg.l1) + 0.08;
      const d = THREE.MathUtils.clamp(rawDist, minReach, maxReach);
      if (rawDist < 0.0001) {
        ikDir.set(0, -1, 0);
      } else {
        ikDir.copy(ikToFoot).divideScalar(rawDist);
      }

      // Law of cosines for exact 2-bone triangle
      const cosAlpha = THREE.MathUtils.clamp(
        (leg.l1 * leg.l1 + d * d - leg.l2 * leg.l2) / (2 * leg.l1 * d),
        -1,
        1,
      );
      const sinAlpha = Math.sqrt(Math.max(0, 1 - cosAlpha * cosAlpha));

      // Outward/upward knee bend plane
      ikBendAxis.crossVectors(ikDir, leg.poleDir);
      if (ikBendAxis.lengthSq() < 0.0001) {
        ikBendAxis.set(0, 0, 1);
      } else {
        ikBendAxis.normalize();
      }
      ikPerp.crossVectors(ikBendAxis, ikDir).normalize();
      if (ikPerp.dot(leg.poleDir) < 0) {
        ikPerp.negate();
      }

      ikKnee
        .copy(leg.hipLocalPos)
        .addScaledVector(ikDir, leg.l1 * cosAlpha)
        .addScaledVector(ikPerp, leg.l1 * sinAlpha);

      ikFemurDir.subVectors(ikKnee, leg.hipLocalPos).normalize();
      ikHipQuat.setFromUnitVectors(DOWN, ikFemurDir);

      // Compute exact target position along clamped ray if out of reach
      const footReach = ikFootInBody;
      if (rawDist > maxReach) {
        footReach.copy(leg.hipLocalPos).addScaledVector(ikDir, d);
      }
      ikTibiaDir.subVectors(footReach, ikKnee).normalize();
      ikHipInv.copy(ikHipQuat).invert();
      ikTibiaDir.applyQuaternion(ikHipInv).normalize();
      ikTibiaQuat.setFromUnitVectors(DOWN, ikTibiaDir);

      if (b >= 0.999) {
        leg.hipPivot.quaternion.copy(ikHipQuat);
        leg.tibiaPivot.quaternion.copy(ikTibiaQuat);
      } else {
        leg.hipPivot.quaternion.slerpQuaternions(leg.tuckHipQuat, ikHipQuat, b);
        leg.tibiaPivot.quaternion.slerpQuaternions(leg.tuckTibiaQuat, ikTibiaQuat, b);
      }
    }
  };

  // Solve initial perched IK pose immediately
  updateLegsIK(1);

  // --- 7. Dynamic Impact Frame FX Group ---
  const impactGroup = new THREE.Group();
  impactGroup.position.set(PERCH_POS.x, -0.52, PERCH_POS.z);
  root.add(impactGroup);

  const shockGeo = track(new THREE.RingGeometry(0.32, 0.42, 42));
  shockGeo.rotateX(-Math.PI / 2);
  const shockMat = track(
    new THREE.MeshBasicMaterial({
      color: pal.brightNode,
      transparent: true,
      opacity: 0,
      side: THREE.DoubleSide,
      depthWrite: false,
    }),
  );
  const shockwaveRing = new THREE.Mesh(shockGeo, shockMat);
  shockwaveRing.scale.setScalar(0.05);
  impactGroup.add(shockwaveRing);

  const streakPos: number[] = [];
  for (let i = 0; i < 14; i++) {
    const phi = (i / 14) * Math.PI * 2;
    const elev = ((i % 3) - 1) * 0.35;
    const dx = Math.cos(phi) * Math.cos(elev);
    const dy = Math.sin(elev) + 0.15;
    const dz = Math.sin(phi) * Math.cos(elev);
    streakPos.push(dx * 0.35, dy * 0.35, dz * 0.35, dx * 1.15, dy * 1.15, dz * 1.15);
  }
  const streakGeo = track(new THREE.BufferGeometry());
  streakGeo.setAttribute('position', new THREE.Float32BufferAttribute(streakPos, 3));
  const streakMat = track(
    new THREE.LineBasicMaterial({
      color: pal.brightNode,
      transparent: true,
      opacity: 0,
      depthWrite: false,
    }),
  );
  const speedStreaks = new THREE.LineSegments(streakGeo, streakMat);
  speedStreaks.scale.setScalar(0.2);
  impactGroup.add(speedStreaks);

  const particleCount = 46;
  const pPositions = new Float32Array(particleCount * 3);
  const pVelocities = new Float32Array(particleCount * 3);
  const pGeo = track(new THREE.BufferGeometry());
  pGeo.setAttribute('position', new THREE.BufferAttribute(pPositions, 3));
  const pMat = track(
    new THREE.PointsMaterial({
      color: pal.brightNode,
      size: 0.062,
      transparent: true,
      opacity: 0,
      depthWrite: false,
    }),
  );
  const impactParticles = new THREE.Points(pGeo, pMat);
  impactGroup.add(impactParticles);

  const impactParticleState: ImpactParticleState = {
    positions: pPositions,
    velocities: pVelocities,
    count: particleCount,
  };

  // --- 8. Subtle 3D Ambient Snowfall (rotates naturally in world space with camera orbit) ---
  const snowCount = 70;
  const snowPositions = new Float32Array(snowCount * 3);
  const snowBaseX = new Float32Array(snowCount);
  const snowBaseZ = new Float32Array(snowCount);
  const snowFallSpeed = new Float32Array(snowCount);
  const snowPhase = new Float32Array(snowCount);
  const snowSwayAmp = new Float32Array(snowCount);
  const snowSwaySpeed = new Float32Array(snowCount);

  const pickSnowXZ = (): [number, number] => {
    for (let attempt = 0; attempt < 8; attempt++) {
      const sx = (Math.random() - 0.5) * 10.4;
      const sz = (Math.random() - 0.5) * 10.4;
      if (Math.hypot(sx - PERCH_POS.x, sz - PERCH_POS.z) >= 0.72) {
        return [sx, sz];
      }
    }
    return [2.4, 2.4];
  };

  for (let i = 0; i < snowCount; i++) {
    const [sx, sz] = pickSnowXZ();
    const sy = -2.2 + Math.random() * 6.6;
    snowBaseX[i] = sx;
    snowBaseZ[i] = sz;
    snowPositions[i * 3] = sx;
    snowPositions[i * 3 + 1] = sy;
    snowPositions[i * 3 + 2] = sz;
    snowFallSpeed[i] = 0.20 + Math.random() * 0.24;
    snowPhase[i] = Math.random() * Math.PI * 2;
    snowSwayAmp[i] = 0.12 + Math.random() * 0.20;
    snowSwaySpeed[i] = 0.45 + Math.random() * 0.50;
  }

  const snowTex = track(createSnowflakeTexture());
  const snowGeo = track(new THREE.BufferGeometry());
  const snowPosAttr = new THREE.BufferAttribute(snowPositions, 3);
  snowGeo.setAttribute('position', snowPosAttr);

  const snowMat = track(
    new THREE.PointsMaterial({
      map: snowTex,
      color: initialTheme === 'dark' ? 0xe0f2fe : 0x0284c7,
      size: 0.22,
      sizeAttenuation: true,
      transparent: true,
      opacity: initialTheme === 'dark' ? 0.78 : 0.56,
      blending: initialTheme === 'dark' ? THREE.AdditiveBlending : THREE.NormalBlending,
      depthWrite: false,
    }),
  );
  const snowPoints = new THREE.Points(snowGeo, snowMat);
  snowPoints.name = 'mecoptera-ambient-snow';
  root.add(snowPoints);

  const updateSnow = (dt: number, elapsedSec: number) => {
    for (let i = 0; i < snowCount; i++) {
      const idx = i * 3;
      let y = snowPositions[idx + 1] - snowFallSpeed[i] * dt;
      if (y < -2.2) {
        y = 4.4;
      }
      const p = elapsedSec * snowSwaySpeed[i] + snowPhase[i];
      snowPositions[idx] = snowBaseX[i] + Math.sin(p) * snowSwayAmp[i];
      snowPositions[idx + 1] = y;
      snowPositions[idx + 2] = snowBaseZ[i] + Math.cos(p * 0.8) * snowSwayAmp[i];
    }
    snowPosAttr.needsUpdate = true;
  };

  const applyTheme = (theme: SceneTheme) => {
    const next = SCENE_PALETTES[theme];
    chitinDarkMat.color.setHex(next.chitinDark);
    chitinMidMat.color.setHex(next.chitinMid);
    chitinMidMat.emissive.setHex(next.wireframe);
    chitinLightMat.color.setHex(next.chitinLight);
    chitinLightMat.emissive.setHex(next.wireframe);
    eyeMat.color.setHex(next.eyeFill);
    eyeMat.emissive.setHex(next.eyeEmissive);
    tailMat.color.setHex(next.tailBase);
    tailMat.emissive.setHex(next.tailEmissive);
    wireMat.color.setHex(next.wireframe);
    wireSoftMat.color.setHex(next.wireframeSoft);
    legLineMat.color.setHex(next.brightNode);
    nodeMat.color.setHex(next.brightNode);
    twigEdgeMat.color.setHex(next.twigEdge);
    radarMat.color.setHex(next.radar);
    radarMutedMat.color.setHex(next.radarMuted);
    shockMat.color.setHex(next.brightNode);
    streakMat.color.setHex(next.brightNode);
    pMat.color.setHex(next.brightNode);
    snowMat.color.setHex(theme === 'dark' ? 0xe0f2fe : 0x0284c7);
    snowMat.opacity = theme === 'dark' ? 0.78 : 0.56;
    snowMat.blending = theme === 'dark' ? THREE.AdditiveBlending : THREE.NormalBlending;
    snowMat.needsUpdate = true;
    paintTwigVertexColors(mainBranchGeo, next.twigTop, next.twigBottom);
    paintTwigVertexColors(shoot1Geo, next.twigTop, next.twigBottom);
    paintTwigVertexColors(shoot2Geo, next.twigTop, next.twigBottom);
    for (const wm of wingEdgeMaterials) {
      wm.color.setHex(next.wireframe);
    }

    const prevFore = foreWingTex;
    const prevHind = hindWingTex;
    foreWingTex = createWingCanvasTexture(theme, false);
    hindWingTex = createWingCanvasTexture(theme, true);
    foreWingMat.map = foreWingTex;
    hindWingMat.map = hindWingTex;
    foreWingMat.needsUpdate = true;
    hindWingMat.needsUpdate = true;
    prevFore.dispose();
    prevHind.dispose();
  };

  const setImpactFlash = (amount: number) => {
    const a = THREE.MathUtils.clamp(amount, 0, 1);
    chitinMidMat.emissiveIntensity = 0.08 + a * 1.15;
    chitinLightMat.emissiveIntensity = 0.14 + a * 1.3;
    tailMat.emissiveIntensity = 0.32 + a * 1.25;
    for (const wm of wingEdgeMaterials) {
      wm.opacity = 0.85 + a * 0.15;
    }
  };

  const dispose = () => {
    foreWingTex.dispose();
    hindWingTex.dispose();
    for (const d of disposables) {
      d.dispose();
    }
  };

  return {
    root,
    flyRoot,
    bodyGroup,
    headGroup,
    tailPivot,
    tailTipPivot,
    antennaLeft,
    antennaRight,
    wings,
    legs,
    veinNodes,
    twigPivot,
    radarGroup,
    impactGroup,
    shockwaveRing,
    speedStreaks,
    impactParticles,
    impactParticleState,
    hitCollider,
    wingEdgeMaterials,
    updateLegsIK,
    updateSnow,
    applyTheme,
    setImpactFlash,
    dispose,
  };
}
