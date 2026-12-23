import gsap from 'gsap';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import {
  buildMecopteraRig,
  PERCH_POS,
  SCENE_PALETTES,
  type MecopteraRig,
  type SceneTheme,
} from './mecopteraModel';

export interface Mecoptera3DControllerOptions {
  container: HTMLElement;
  theme: SceneTheme;
  reducedMotion: boolean;
  isUserTyping: () => boolean;
  onFlyingChange?: (flying: boolean) => void;
  onContextLost?: () => void;
}

// Slightly pulled back & centered so full antennae, wings, tail, twig, and radar rings stay unclipped across 360° orbit
const DEFAULT_CAMERA_POS = new THREE.Vector3(5.35, 2.25, 6.75);
const DEFAULT_TARGET = new THREE.Vector3(0.05, -0.15, 0);
const AUTO_ROTATE_SPEED = 0.72; // ~30–35s per full 360° orbit
const RESUME_ORBIT_DELAY_MS = 5000;

export class Mecoptera3DController {
  private container: HTMLElement;
  private renderer: THREE.WebGLRenderer;
  private scene: THREE.Scene;
  private camera: THREE.PerspectiveCamera;
  private controls: OrbitControls;
  private rig: MecopteraRig;
  private hemiLight: THREE.HemisphereLight;
  private keyLight: THREE.DirectionalLight;
  private rimLight: THREE.PointLight;
  private fillLight: THREE.DirectionalLight;
  private resizeObserver: ResizeObserver;
  private raycaster = new THREE.Raycaster();
  private pointerNdc = new THREE.Vector2();
  private hoverParallax = new THREE.Vector2();

  private theme: SceneTheme;
  private reducedMotion: boolean;
  private isUserTyping: () => boolean;
  private onFlyingChange?: (flying: boolean) => void;
  private onContextLost?: () => void;

  private orbitPausedByUser = false;
  private isDragging = false;
  private isFlying = false;
  private isHovered = false;
  private disposed = false;

  private rafId: number | null = null;
  private lastFrameMs = 0;
  private elapsedSec = 0;
  private wingFlutterAmt = 0;
  private nextFlutterAt = 4.2;
  private autoFlightTimer: number | null = null;
  private resumeOrbitTimer: number | null = null;
  private activeTimeline: gsap.core.Timeline | null = null;
  private idleBlend = 1;
  private idleBlendTween: gsap.core.Tween | null = null;
  private orbitSpeedTween: gsap.core.Tween | null = null;
  private cameraShakeAmt = 0;
  private particlesActive = false;
  private particleAge = 0;
  private currentIkBlend = 1;

  private pointerDownPos = { x: 0, y: 0 };
  private baseTargetOffset = new THREE.Vector3();
  private lookAtScratch = new THREE.Vector3();
  private tangentScratch = new THREE.Vector3();
  private pointScratch = new THREE.Vector3();

  // Launch origin matches exact crouched stance so liftoff has zero jump/snap
  private readonly launchPos = new THREE.Vector3(PERCH_POS.x - 0.05, PERCH_POS.y - 0.11, PERCH_POS.z);

  private outboundCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(PERCH_POS.x - 0.05, PERCH_POS.y - 0.11, PERCH_POS.z),
    new THREE.Vector3(0.65, 0.42, 0.35),
    new THREE.Vector3(2.1, 1.55, 1.15),
    new THREE.Vector3(4.5, 2.85, 0.55),
    new THREE.Vector3(7.4, 4.0, -1.0),
  ]);

  // Approach glides cleanly above perch to hover-brake point, then settles vertically onto PERCH_POS (never crashes into twig!)
  private inboundCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(-6.8, 3.2, -1.2),
    new THREE.Vector3(-3.6, 1.9, 0.72),
    new THREE.Vector3(-1.35, 0.92, 0.34),
    new THREE.Vector3(-0.36, PERCH_POS.y + 0.44, 0.06),
    new THREE.Vector3(PERCH_POS.x, PERCH_POS.y, PERCH_POS.z),
  ]);

  constructor(options: Mecoptera3DControllerOptions) {
    this.container = options.container;
    this.theme = options.theme;
    this.reducedMotion = options.reducedMotion;
    this.isUserTyping = options.isUserTyping;
    this.onFlyingChange = options.onFlyingChange;
    this.onContextLost = options.onContextLost;

    const width = Math.max(this.container.clientWidth, 1);
    const height = Math.max(this.container.clientHeight, 1);

    this.scene = new THREE.Scene();
    this.camera = new THREE.PerspectiveCamera(34, width / height, 0.1, 60);
    this.camera.position.copy(DEFAULT_CAMERA_POS);

    this.renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: 'high-performance',
    });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    this.renderer.setSize(width, height, false);
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.15;
    this.renderer.domElement.style.width = '100%';
    this.renderer.domElement.style.height = '100%';
    this.renderer.domElement.style.display = 'block';
    this.renderer.domElement.style.cursor = 'grab';
    this.container.appendChild(this.renderer.domElement);

    // Rich Glacier Sky multi-light setup
    const pal = SCENE_PALETTES[this.theme];
    this.hemiLight = new THREE.HemisphereLight(pal.hemiSky, pal.hemiGround, pal.hemiIntensity);
    this.scene.add(this.hemiLight);

    this.keyLight = new THREE.DirectionalLight(0xffffff, pal.keyIntensity);
    this.keyLight.position.set(5, 7, 5);
    this.scene.add(this.keyLight);

    this.fillLight = new THREE.DirectionalLight(pal.fillColor, pal.fillIntensity);
    this.fillLight.position.set(-5, 2.5, -4);
    this.scene.add(this.fillLight);

    this.rimLight = new THREE.PointLight(pal.rimColor, pal.rimIntensity, 16, 1.5);
    this.rimLight.position.set(-1.6, 2.2, 2.6);
    this.scene.add(this.rimLight);

    // Procedural Mecoptera + Twig + Radar + Impact FX
    this.rig = buildMecopteraRig(this.theme);
    this.scene.add(this.rig.root);

    // OrbitControls: free 360° drag, NO zoom, NO pan, smooth auto-orbit
    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.target.copy(DEFAULT_TARGET);
    this.controls.enableZoom = false;
    this.controls.enablePan = false;
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.06;
    this.controls.minPolarAngle = Math.PI * 0.24;
    this.controls.maxPolarAngle = Math.PI * 0.70;
    this.controls.autoRotate = !this.reducedMotion && !this.orbitPausedByUser;
    this.controls.autoRotateSpeed = AUTO_ROTATE_SPEED;
    this.controls.update();

    this.controls.addEventListener('start', this.handleControlsStart);
    this.controls.addEventListener('end', this.handleControlsEnd);

    const dom = this.renderer.domElement;
    dom.addEventListener('pointerdown', this.handlePointerDown);
    dom.addEventListener('pointermove', this.handlePointerMove);
    dom.addEventListener('pointerup', this.handlePointerUp);
    dom.addEventListener('pointerleave', this.handlePointerLeave);
    dom.addEventListener('webglcontextlost', this.handleContextLost, false);

    document.addEventListener('visibilitychange', this.handleVisibilityChange);

    this.resizeObserver = new ResizeObserver(this.handleResize);
    this.resizeObserver.observe(this.container);

    // Ensure IK feet sit flush on twig for initial render
    this.rig.updateLegsIK(1);
    this.renderOnce();

    if (!this.reducedMotion) {
      this.startLoop();
      this.scheduleAutoFlight();
    }
  }

  public setTheme(theme: SceneTheme) {
    if (this.theme === theme || this.disposed) return;
    this.theme = theme;
    const pal = SCENE_PALETTES[theme];
    this.hemiLight.color.setHex(pal.hemiSky);
    this.hemiLight.groundColor.setHex(pal.hemiGround);
    this.hemiLight.intensity = pal.hemiIntensity;
    this.keyLight.intensity = pal.keyIntensity;
    this.fillLight.color.setHex(pal.fillColor);
    this.fillLight.intensity = pal.fillIntensity;
    this.rimLight.color.setHex(pal.rimColor);
    this.rimLight.intensity = pal.rimIntensity;
    this.rig.applyTheme(theme);
    this.renderOnce();
  }

  public setReducedMotion(reduced: boolean) {
    if (this.reducedMotion === reduced || this.disposed) return;
    this.reducedMotion = reduced;
    if (reduced) {
      this.stopLoop();
      this.clearAutoFlightTimer();
      this.clearResumeOrbitTimer();
      this.activeTimeline?.kill();
      this.activeTimeline = null;
      this.idleBlendTween?.kill();
      this.idleBlendTween = null;
      this.orbitSpeedTween?.kill();
      this.orbitSpeedTween = null;
      this.idleBlend = 1;
      this.isFlying = false;
      this.currentIkBlend = 1;
      this.onFlyingChange?.(false);
      this.controls.autoRotate = false;
      this.controls.autoRotateSpeed = AUTO_ROTATE_SPEED;
      this.resetRigPose();
      this.rig.updateLegsIK(1);
      this.renderOnce();
    } else {
      this.controls.autoRotate = !this.orbitPausedByUser && !this.isDragging;
      if (!document.hidden) {
        this.startLoop();
        this.scheduleAutoFlight();
      }
    }
  }

  public setOrbitPaused(paused: boolean) {
    this.orbitPausedByUser = paused;
    this.clearResumeOrbitTimer();
    if (paused) {
      this.controls.autoRotate = false;
    } else if (!this.reducedMotion && !this.isDragging && !this.isFlying) {
      this.controls.autoRotate = true;
    }
    if (this.reducedMotion) {
      this.renderOnce();
    }
  }

  public triggerFlight() {
    if (this.disposed || this.isFlying || this.reducedMotion || document.hidden) return;
    this.isFlying = true;
    this.onFlyingChange?.(true);
    this.clearAutoFlightTimer();
    this.idleBlendTween?.kill();
    this.idleBlendTween = null;
    this.orbitSpeedTween?.kill();
    this.orbitSpeedTween = null;
    this.renderer.domElement.style.cursor = 'default';

    // Capture exact live idle frame so anticipation crouch starts seamlessly with zero jump
    const startPosY = this.rig.flyRoot.position.y;
    const startRotZ = this.rig.flyRoot.rotation.z;
    const startTwigZ = this.rig.twigPivot.rotation.z;
    const startTailZ = this.rig.tailPivot.rotation.z;
    const startTailTipZ = this.rig.tailTipPivot.rotation.z;
    const startHeadZ = this.rig.headGroup.rotation.z;
    const startAntLZ = this.rig.antennaLeft.rotation.z;
    const startAntLY = this.rig.antennaLeft.rotation.y;
    const startAntRZ = this.rig.antennaRight.rotation.z;
    const startAntRY = this.rig.antennaRight.rotation.y;
    const startTarget = this.controls.target.clone();
    this.idleBlend = 0;

    const prevAutoRotate = this.controls.autoRotate;
    this.controls.autoRotate = false;

    const pal = SCENE_PALETTES[this.theme];
    const shockMat = this.rig.shockwaveRing.material as THREE.MeshBasicMaterial;
    const streakMat = this.rig.speedStreaks.material as THREE.LineBasicMaterial;
    const particleMat = this.rig.impactParticles.material as THREE.PointsMaterial;

    // Continuous blend drivers — zero snapbacks!
    const state = {
      crouch: 0,
      ikBlend: 1,
      wingSpread: 0,
      flapAmp: 0,
      outProgress: 0,
      inProgress: 0,
      orientBlend: 0,
      impactFlash: 0,
      touchdownSettle: 0,
      tailStreamline: 0,
    };

    const startCamPos = this.camera.position.clone();
    const dollyDir = startCamPos.clone().sub(this.controls.target).normalize();
    const startRadius = startCamPos.distanceTo(this.controls.target);

    const tl = gsap.timeline({
      onComplete: () => {
        this.activeTimeline = null;
        this.idleBlend = 0;
        this.isFlying = false;
        this.currentIkBlend = 1;
        this.baseTargetOffset.set(0, 0, 0);
        this.onFlyingChange?.(false);
        this.renderer.domElement.style.cursor = this.isHovered ? 'pointer' : 'grab';

        // Smoothly ramp idle breathing/sway back in from 0 -> 1 (zero single-frame snap!)
        this.idleBlendTween = gsap.to(this, {
          idleBlend: 1,
          duration: 0.85,
          ease: 'power2.out',
          onComplete: () => {
            this.idleBlendTween = null;
          },
        });

        // Smoothly accelerate auto-orbit back from 0 -> AUTO_ROTATE_SPEED
        const shouldResumeOrbit =
          !this.orbitPausedByUser && !this.isDragging && !this.reducedMotion && prevAutoRotate;
        if (shouldResumeOrbit) {
          this.controls.autoRotateSpeed = 0;
          this.controls.autoRotate = true;
          this.orbitSpeedTween = gsap.to(this.controls, {
            autoRotateSpeed: AUTO_ROTATE_SPEED,
            duration: 0.9,
            ease: 'power2.out',
            onComplete: () => {
              this.orbitSpeedTween = null;
            },
          });
        }
        this.scheduleAutoFlight();
      },
    });
    this.activeTimeline = tl;

    // Phase A: Fluid Anticipation Crouch blending from exact live idle frame (feet STAY LOCKED via IK!) (0.34s)
    tl.to(state, {
      crouch: 1,
      wingSpread: 0.55,
      flapAmp: 0.16,
      duration: 0.34,
      ease: 'power2.inOut',
      onUpdate: () => {
        const c = state.crouch;
        this.currentIkBlend = 1;
        this.rig.flyRoot.position.set(
          THREE.MathUtils.lerp(PERCH_POS.x, this.launchPos.x, c),
          THREE.MathUtils.lerp(startPosY, this.launchPos.y, c),
          PERCH_POS.z,
        );
        this.rig.flyRoot.rotation.set(0, 0, THREE.MathUtils.lerp(startRotZ, 0.20, c));
        this.rig.headGroup.rotation.z = THREE.MathUtils.lerp(startHeadZ, -0.14, c);
        this.rig.tailPivot.rotation.z = THREE.MathUtils.lerp(startTailZ, -0.16, c);
        this.rig.tailTipPivot.rotation.z = THREE.MathUtils.lerp(startTailTipZ, 0, c);
        this.rig.antennaLeft.rotation.z = THREE.MathUtils.lerp(startAntLZ, 0, c);
        this.rig.antennaLeft.rotation.y = THREE.MathUtils.lerp(startAntLY, 0, c);
        this.rig.antennaRight.rotation.z = THREE.MathUtils.lerp(startAntRZ, 0, c);
        this.rig.antennaRight.rotation.y = THREE.MathUtils.lerp(startAntRY, 0, c);
        this.rig.twigPivot.rotation.z = THREE.MathUtils.lerp(startTwigZ, -0.038, c);
        this.applyWingsBlend(state.wingSpread, state.flapAmp);
        if (!this.isDragging) {
          this.controls.target.lerpVectors(startTarget, DEFAULT_TARGET, c);
          const r = startRadius * (1 - c * 0.07);
          this.camera.position.copy(this.controls.target).addScaledVector(dollyDir, r);
        }
      },
    });

    // Phase B: Impact Frame Burst at Liftoff (rim flash + shockwave + streaks + dewdrop burst + twig recoil)
    tl.call(() => {
      this.spawnImpactParticles();
      this.cameraShakeAmt = 0.09;
      particleMat.opacity = 0.95;
      shockMat.opacity = 0.90;
      streakMat.opacity = 0.92;
      this.rig.shockwaveRing.scale.setScalar(0.18);
      this.rig.speedStreaks.scale.setScalar(0.32);
    });
    tl.to(state, {
      impactFlash: 1,
      duration: 0.06,
      ease: 'power4.out',
      onUpdate: () => {
        this.rig.setImpactFlash(state.impactFlash);
        this.rimLight.intensity = pal.rimIntensity + state.impactFlash * 6.2;
      },
    });
    tl.to(this.rig.shockwaveRing.scale, { x: 4.2, y: 4.2, z: 4.2, duration: 0.56, ease: 'power3.out' }, '<');
    tl.to(shockMat, { opacity: 0, duration: 0.56, ease: 'power2.out' }, '<');
    tl.to(this.rig.speedStreaks.scale, { x: 2.35, y: 2.35, z: 2.35, duration: 0.34, ease: 'power3.out' }, '<');
    tl.to(streakMat, { opacity: 0, duration: 0.34, ease: 'power2.out' }, '<');
    tl.to(this.rig.twigPivot.rotation, { z: 0.036, duration: 0.09, ease: 'power2.out' }, '<');
    tl.to(this.rig.twigPivot.rotation, { z: 0, duration: 0.85, ease: 'elastic.out(1.12, 0.34)' }, '>');
    tl.to(
      state,
      {
        impactFlash: 0,
        duration: 0.24,
        ease: 'power2.out',
        onUpdate: () => {
          this.rig.setImpactFlash(state.impactFlash);
          this.rimLight.intensity = pal.rimIntensity + state.impactFlash * 6.2;
        },
      },
      '<0.06',
    );

    // Phase C: Smooth Curved Flight Out (1.22s)
    tl.to(
      state,
      {
        outProgress: 1,
        wingSpread: 1,
        flapAmp: 1,
        tailStreamline: 1,
        duration: 1.22,
        ease: 'power1.in',
        onUpdate: () => {
          const p = state.outProgress;
          this.currentIkBlend = 1 - THREE.MathUtils.smoothstep(p, 0.0, 0.20);
          state.orientBlend = THREE.MathUtils.smoothstep(p, 0.0, 0.26);
          this.outboundCurve.getPointAt(p, this.pointScratch);
          this.outboundCurve.getTangentAt(p, this.tangentScratch);

          this.rig.flyRoot.position.copy(this.pointScratch);
          const pitch = Math.atan2(
            this.tangentScratch.y,
            Math.hypot(this.tangentScratch.x, this.tangentScratch.z),
          );
          const yaw = Math.atan2(-this.tangentScratch.z, this.tangentScratch.x);

          // Blend smoothly from crouch pitch (0.20) to tangent pitch/yaw — zero snap!
          this.rig.flyRoot.rotation.set(
            0,
            THREE.MathUtils.lerp(0, yaw, state.orientBlend),
            THREE.MathUtils.lerp(0.20, pitch * 0.72, state.orientBlend),
          );
          this.rig.tailPivot.rotation.z = THREE.MathUtils.lerp(-0.16, 0.32, state.tailStreamline);
          this.rig.headGroup.rotation.z = THREE.MathUtils.lerp(-0.14, 0.08, state.tailStreamline);
          this.applyWingsBlend(state.wingSpread, state.flapAmp);

          // Subtle camera tracking pull back
          const track = Math.sin(p * Math.PI);
          this.lookAtScratch.copy(DEFAULT_TARGET).lerp(new THREE.Vector3(0.75, 0.50, 0.15), track * 0.32);
          this.controls.target.copy(this.lookAtScratch);
          if (!this.isDragging) {
            const r = THREE.MathUtils.lerp(startRadius * 0.93, startRadius, p);
            this.camera.position.copy(this.controls.target).addScaledVector(dollyDir, r);
          }
        },
      },
      '<0.01',
    );

    // Phase D: Brief off-screen beat (0.45s)
    tl.to({}, { duration: 0.45 });

    // Phase E: Hover-Flare Approach & Fluid Landing (1.58s, zero crash into twig!)
    tl.to(state, {
      inProgress: 1,
      duration: 1.58,
      ease: 'power2.out',
      onUpdate: () => {
        const p = state.inProgress;
        this.inboundCurve.getPointAt(p, this.pointScratch);
        this.inboundCurve.getTangentAt(p, this.tangentScratch);
        this.rig.flyRoot.position.copy(this.pointScratch);

        const curvePitch = Math.atan2(
          this.tangentScratch.y,
          Math.hypot(this.tangentScratch.x, this.tangentScratch.z),
        );
        const curveYaw = Math.atan2(-this.tangentScratch.z, this.tangentScratch.x);

        // Air-brake nose-up flare during final hover descent, leveling cleanly to 0 at touchdown!
        const flareIn = THREE.MathUtils.smoothstep(p, 0.58, 0.80);
        const flareOut = THREE.MathUtils.smoothstep(p, 0.84, 1.0);
        const targetFlarePitch = THREE.MathUtils.lerp(0.24, 0.0, flareOut);
        const blendedPitch = THREE.MathUtils.lerp(curvePitch * 0.72, targetFlarePitch, flareIn);
        const blendedYaw = THREE.MathUtils.lerp(curveYaw, 0.0, THREE.MathUtils.smoothstep(p, 0.62, 0.96));

        this.rig.flyRoot.rotation.set(0, blendedYaw, blendedPitch);

        // Legs extend early and lock smoothly onto the exact twig surface by p = 0.98
        this.currentIkBlend = THREE.MathUtils.smoothstep(p, 0.62, 0.98);

        // Wingbeat decelerates smoothly ALL the way to 0 before touchdown (no residual buzz!)
        const flapEnv = 1 - THREE.MathUtils.smoothstep(p, 0.66, 0.96);
        const spreadEnv = 1 - THREE.MathUtils.smoothstep(p, 0.72, 1.0) * 0.78;
        const tailEnv = 1 - THREE.MathUtils.smoothstep(p, 0.60, 0.96);

        this.rig.tailPivot.rotation.z = THREE.MathUtils.lerp(0, 0.32, tailEnv);
        this.rig.tailTipPivot.rotation.z = 0;
        this.rig.headGroup.rotation.z = THREE.MathUtils.lerp(0, 0.08, tailEnv);
        this.rig.antennaLeft.rotation.set(0, 0, 0);
        this.rig.antennaRight.rotation.set(0, 0, 0);
        this.applyWingsBlend(spreadEnv, flapEnv);

        this.controls.target.lerp(DEFAULT_TARGET, 0.12);
      },
    });

    // Phase F: Soft Touchdown Cushion & Seamless Wing Fold into Zero-Offset Idle Start (0.62s)
    const settleStartTarget = new THREE.Vector3();
    tl.call(() => {
      settleStartTarget.copy(this.controls.target);
    });
    tl.to(state, {
      touchdownSettle: 1,
      duration: 0.62,
      ease: 'power2.out',
      onUpdate: () => {
        const s = state.touchdownSettle;
        this.currentIkBlend = 1;
        // Soft damped cushion dip & rebound on twig while feet stay glued via IK!
        const dip = Math.sin(s * Math.PI) * (1 - s) * 0.055;
        this.rig.twigPivot.rotation.z = -dip * 0.75;
        this.rig.flyRoot.position.set(PERCH_POS.x, PERCH_POS.y - dip * 0.8, PERCH_POS.z);
        this.rig.flyRoot.rotation.set(0, 0, -dip * 0.25);

        // Fold wings seamlessly from 0.22 -> 0 with flapAmp = 0 (exact match to Phase E end & idleBlend = 0!)
        this.applyWingsBlend((1 - s) * 0.22, 0);
        this.rig.tailPivot.rotation.z = 0;
        this.rig.tailTipPivot.rotation.z = 0;
        this.rig.headGroup.rotation.z = 0;
        this.rig.antennaLeft.rotation.set(0, 0, 0);
        this.rig.antennaRight.rotation.set(0, 0, 0);
        this.controls.target.lerpVectors(settleStartTarget, DEFAULT_TARGET, s);
      },
    });
  }

  public dispose() {
    this.disposed = true;
    this.stopLoop();
    this.clearAutoFlightTimer();
    this.clearResumeOrbitTimer();
    this.activeTimeline?.kill();
    this.activeTimeline = null;
    this.idleBlendTween?.kill();
    this.idleBlendTween = null;
    this.orbitSpeedTween?.kill();
    this.orbitSpeedTween = null;

    this.controls.removeEventListener('start', this.handleControlsStart);
    this.controls.removeEventListener('end', this.handleControlsEnd);
    this.controls.dispose();

    const dom = this.renderer.domElement;
    dom.removeEventListener('pointerdown', this.handlePointerDown);
    dom.removeEventListener('pointermove', this.handlePointerMove);
    dom.removeEventListener('pointerup', this.handlePointerUp);
    dom.removeEventListener('pointerleave', this.handlePointerLeave);
    dom.removeEventListener('webglcontextlost', this.handleContextLost, false);

    document.removeEventListener('visibilitychange', this.handleVisibilityChange);
    this.resizeObserver.disconnect();

    this.rig.dispose();
    this.renderer.dispose();
    if (dom.parentNode === this.container) {
      this.container.removeChild(dom);
    }
  }

  /**
   * Symmetric mirror-accurate wing blending between resting V-splay and full active flight stroke.
   */
  private applyWingsBlend(wingSpread: number, flapAmp: number) {
    const osc = Math.sin(this.elapsedSec * 138);
    for (const w of this.rig.wings) {
      // Spread slightly wider outward in flight so strokes have crisp silhouette
      const splay = w.baseSplay + wingSpread * (w.kind === 'fore' ? 0.34 : 0.26);
      w.mountPivot.rotation.y = w.side === 'L' ? -(Math.PI - splay) : Math.PI - splay;

      // Symmetrical upward/downward flap around local +Z (never crosses body or tail!)
      const strokeRange = w.kind === 'fore' ? 0.62 : 0.46;
      const liftBias = wingSpread * 0.16;
      w.flapPivot.rotation.z = w.baseDihedral + liftBias + osc * strokeRange * flapAmp;

      // Subtle dynamic pronation/supination twist during wingbeat
      const basePitch = w.side === 'L' ? -w.baseRoll : w.baseRoll;
      const twist = (w.side === 'L' ? -1 : 1) * Math.cos(this.elapsedSec * 138) * 0.14 * flapAmp;
      w.flapPivot.rotation.x = basePitch + twist;
    }
  }

  private resetRigPose() {
    this.rig.flyRoot.position.copy(PERCH_POS);
    this.rig.flyRoot.rotation.set(0, 0, 0);
    this.rig.headGroup.rotation.set(0, 0, 0);
    this.rig.tailPivot.rotation.set(0, 0, 0);
    this.rig.tailTipPivot.rotation.set(0, 0, 0);
    this.rig.twigPivot.rotation.set(0, 0, 0);
    this.rig.setImpactFlash(0);
    this.rimLight.intensity = SCENE_PALETTES[this.theme].rimIntensity;
    for (const w of this.rig.wings) {
      w.mountPivot.rotation.y = w.side === 'L' ? -(Math.PI - w.baseSplay) : Math.PI - w.baseSplay;
      w.flapPivot.rotation.z = w.baseDihedral;
      w.flapPivot.rotation.x = w.side === 'L' ? -w.baseRoll : w.baseRoll;
    }
  }

  private spawnImpactParticles() {
    const st = this.rig.impactParticleState;
    for (let i = 0; i < st.count; i++) {
      const idx = i * 3;
      st.positions[idx] = (Math.random() - 0.5) * 0.28;
      st.positions[idx + 1] = (Math.random() - 0.5) * 0.10;
      st.positions[idx + 2] = (Math.random() - 0.5) * 0.28;

      const angle = Math.random() * Math.PI * 2;
      const speed = 1.4 + Math.random() * 2.8;
      st.velocities[idx] = Math.cos(angle) * speed;
      st.velocities[idx + 1] = 0.8 + Math.random() * 2.5;
      st.velocities[idx + 2] = Math.sin(angle) * speed;
    }
    (this.rig.impactParticles.geometry.attributes.position as THREE.BufferAttribute).needsUpdate = true;
    this.particlesActive = true;
    this.particleAge = 0;
  }

  private updateIdleMotion(dt: number) {
    const t = this.elapsedSec;
    this.rig.radarGroup.rotation.y += dt * 0.045;
    this.rig.updateSnow(dt, t);

    if (!this.isFlying) {
      const ib = this.idleBlend;
      this.rig.twigPivot.rotation.z = Math.sin(t * 1.15) * 0.010 * ib;
      this.rig.flyRoot.position.set(
        PERCH_POS.x,
        PERCH_POS.y + Math.sin(t * 2.0) * 0.018 * ib,
        PERCH_POS.z,
      );
      this.rig.flyRoot.rotation.set(0, 0, Math.sin(t * 1.4) * 0.012 * ib);

      // Twin antennae sway out of phase
      this.rig.antennaLeft.rotation.z = Math.sin(t * 2.0) * 0.06 * ib;
      this.rig.antennaLeft.rotation.y = Math.cos(t * 1.4) * 0.045 * ib;
      this.rig.antennaRight.rotation.z = Math.sin(t * 2.35 + 1.4) * 0.06 * ib;
      this.rig.antennaRight.rotation.y = Math.cos(t * 1.6 + 0.9) * 0.045 * ib;

      // Male scorpion tail slow curling flex
      this.rig.tailPivot.rotation.z = Math.sin(t * 1.25) * 0.065 * ib;
      this.rig.tailTipPivot.rotation.z = Math.sin(t * 1.65 + 0.8) * 0.08 * ib;

      // Occasional wing micro-shiver/flutter burst
      if (t >= this.nextFlutterAt && ib > 0.8) {
        this.wingFlutterAmt = 1.0;
        this.nextFlutterAt = t + 3.6 + Math.random() * 3.0;
      }
      if (this.wingFlutterAmt > 0.01) {
        this.wingFlutterAmt *= Math.exp(-dt * 6.5);
      } else {
        this.wingFlutterAmt = 0;
      }

      const flutterWave = Math.sin(t * 62) * 0.085 * this.wingFlutterAmt * ib;
      for (const w of this.rig.wings) {
        const breathe = Math.sin(t * 2.0 + (w.kind === 'hind' ? 0.5 : 0)) * 0.022 * ib;
        w.mountPivot.rotation.y = w.side === 'L' ? -(Math.PI - w.baseSplay) : Math.PI - w.baseSplay;
        w.flapPivot.rotation.z = w.baseDihedral + breathe + flutterWave;
        w.flapPivot.rotation.x = w.side === 'L' ? -w.baseRoll : w.baseRoll;
      }
    }

    // Solve real-time 2-bone leg IK every frame so feet NEVER pierce or hover off the twig!
    this.rig.updateLegsIK(this.currentIkBlend);

    // Pulsing vein light nodes
    for (const vn of this.rig.veinNodes) {
      const pulse = 0.72 + Math.sin(t * 3.1 + vn.phase) * 0.40;
      vn.mesh.scale.setScalar(vn.baseScale * pulse);
    }

    // Dewdrop/energy particle physics
    if (this.particlesActive) {
      this.particleAge += dt;
      const st = this.rig.impactParticleState;
      const pMat = this.rig.impactParticles.material as THREE.PointsMaterial;
      for (let i = 0; i < st.count; i++) {
        const idx = i * 3;
        st.velocities[idx + 1] -= dt * 4.8;
        st.velocities[idx] *= 0.985;
        st.velocities[idx + 2] *= 0.985;
        st.positions[idx] += st.velocities[idx] * dt;
        st.positions[idx + 1] += st.velocities[idx + 1] * dt;
        st.positions[idx + 2] += st.velocities[idx + 2] * dt;
      }
      (this.rig.impactParticles.geometry.attributes.position as THREE.BufferAttribute).needsUpdate = true;
      pMat.opacity = Math.max(0, 1 - this.particleAge / 0.85);
      if (this.particleAge >= 0.85) {
        this.particlesActive = false;
        pMat.opacity = 0;
      }
    }
  }

  private renderOnce() {
    this.controls.update();
    this.renderer.render(this.scene, this.camera);
  }

  private tick = (nowMs: number) => {
    if (this.disposed) return;
    const rawDt = this.lastFrameMs ? (nowMs - this.lastFrameMs) / 1000 : 1 / 60;
    this.lastFrameMs = nowMs;
    const dt = Math.min(Math.max(rawDt, 0.001), 0.05);
    this.elapsedSec += dt;

    this.updateIdleMotion(dt);

    if (!this.isDragging && !this.isFlying) {
      this.baseTargetOffset.x = THREE.MathUtils.lerp(this.baseTargetOffset.x, this.hoverParallax.x * 0.12, dt * 3.5);
      this.baseTargetOffset.y = THREE.MathUtils.lerp(this.baseTargetOffset.y, this.hoverParallax.y * 0.09, dt * 3.5);
      this.controls.target.set(
        DEFAULT_TARGET.x + this.baseTargetOffset.x,
        DEFAULT_TARGET.y + this.baseTargetOffset.y,
        DEFAULT_TARGET.z,
      );
    }

    this.controls.update();

    if (this.cameraShakeAmt > 0.002) {
      const sx = (Math.random() - 0.5) * this.cameraShakeAmt;
      const sy = (Math.random() - 0.5) * this.cameraShakeAmt;
      this.camera.position.x += sx;
      this.camera.position.y += sy;
      this.renderer.render(this.scene, this.camera);
      this.camera.position.x -= sx;
      this.camera.position.y -= sy;
      this.cameraShakeAmt *= Math.exp(-dt * 18);
    } else {
      this.cameraShakeAmt = 0;
      this.renderer.render(this.scene, this.camera);
    }

    this.rafId = window.requestAnimationFrame(this.tick);
  };

  private startLoop() {
    if (this.rafId !== null || this.disposed || this.reducedMotion) return;
    this.lastFrameMs = performance.now();
    this.rafId = window.requestAnimationFrame(this.tick);
  }

  private stopLoop() {
    if (this.rafId !== null) {
      window.cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  private scheduleAutoFlight(customDelayMs?: number) {
    this.clearAutoFlightTimer();
    if (this.disposed || this.reducedMotion || document.hidden) return;
    const delay = customDelayMs ?? 20_000 + Math.random() * 25_000;
    this.autoFlightTimer = window.setTimeout(() => {
      this.autoFlightTimer = null;
      if (this.disposed || this.reducedMotion || document.hidden || this.isFlying) return;
      if (this.isUserTyping()) {
        this.scheduleAutoFlight(4500);
        return;
      }
      this.triggerFlight();
    }, delay);
  }

  private clearAutoFlightTimer() {
    if (this.autoFlightTimer !== null) {
      window.clearTimeout(this.autoFlightTimer);
      this.autoFlightTimer = null;
    }
  }

  private clearResumeOrbitTimer() {
    if (this.resumeOrbitTimer !== null) {
      window.clearTimeout(this.resumeOrbitTimer);
      this.resumeOrbitTimer = null;
    }
  }

  private handleControlsStart = () => {
    this.isDragging = true;
    this.controls.autoRotate = false;
    this.clearResumeOrbitTimer();
    if (!this.isFlying) {
      this.renderer.domElement.style.cursor = 'grabbing';
    }
  };

  private handleControlsEnd = () => {
    this.isDragging = false;
    if (!this.isFlying) {
      this.renderer.domElement.style.cursor = this.isHovered ? 'pointer' : 'grab';
    }
    if (this.reducedMotion) {
      this.renderOnce();
      return;
    }
    if (!this.orbitPausedByUser && !this.isFlying) {
      this.clearResumeOrbitTimer();
      this.resumeOrbitTimer = window.setTimeout(() => {
        this.resumeOrbitTimer = null;
        if (!this.disposed && !this.orbitPausedByUser && !this.isDragging && !this.isFlying && !this.reducedMotion) {
          this.controls.autoRotate = true;
        }
      }, RESUME_ORBIT_DELAY_MS);
    }
  };

  private updatePointerNdc(ev: PointerEvent) {
    const rect = this.renderer.domElement.getBoundingClientRect();
    this.pointerNdc.x = ((ev.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1;
    this.pointerNdc.y = -((ev.clientY - rect.top) / Math.max(rect.height, 1)) * 2 + 1;
  }

  private hitTestFly(): boolean {
    this.raycaster.setFromCamera(this.pointerNdc, this.camera);
    const hits = this.raycaster.intersectObject(this.rig.hitCollider, false);
    return hits.length > 0;
  }

  private handlePointerDown = (ev: PointerEvent) => {
    this.pointerDownPos = { x: ev.clientX, y: ev.clientY };
    this.updatePointerNdc(ev);
  };

  private handlePointerMove = (ev: PointerEvent) => {
    this.updatePointerNdc(ev);
    this.hoverParallax.set(this.pointerNdc.x, this.pointerNdc.y);

    if (this.reducedMotion) {
      if (this.isDragging) {
        this.renderOnce();
      }
      return;
    }

    if (!this.isDragging && !this.isFlying) {
      const hit = this.hitTestFly();
      this.isHovered = hit;
      this.renderer.domElement.style.cursor = hit ? 'pointer' : 'grab';
    }
  };

  private handlePointerUp = (ev: PointerEvent) => {
    const dx = ev.clientX - this.pointerDownPos.x;
    const dy = ev.clientY - this.pointerDownPos.y;
    const moved = Math.hypot(dx, dy);
    if (moved < 6 && !this.isFlying && !this.reducedMotion) {
      this.updatePointerNdc(ev);
      if (this.hitTestFly()) {
        this.triggerFlight();
      }
    }
  };

  private handlePointerLeave = () => {
    this.hoverParallax.set(0, 0);
    this.isHovered = false;
  };

  private handleVisibilityChange = () => {
    if (document.hidden) {
      this.stopLoop();
      this.activeTimeline?.pause();
      this.clearAutoFlightTimer();
    } else if (!this.reducedMotion && !this.disposed) {
      this.activeTimeline?.resume();
      this.startLoop();
      if (!this.isFlying) {
        this.scheduleAutoFlight();
      }
    }
  };

  private handleResize = () => {
    if (this.disposed) return;
    const w = Math.max(this.container.clientWidth, 1);
    const h = Math.max(this.container.clientHeight, 1);
    this.camera.aspect = w / h;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(w, h, false);
    this.renderOnce();
  };

  private handleContextLost = (ev: Event) => {
    ev.preventDefault();
    this.stopLoop();
    this.activeTimeline?.kill();
    this.onContextLost?.();
  };
}
