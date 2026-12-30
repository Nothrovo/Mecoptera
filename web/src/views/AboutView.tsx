import {
  Activity,
  ArrowRight,
  BarChart3,
  BookMarked,
  CheckCircle2,
  Clock,
  Eye,
  Inbox,
  Keyboard,
  Layers,
  Mail,
  Palette,
  Pause,
  Play,
  Search,
  Settings2,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Zap,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState, type ComponentType, type KeyboardEvent } from 'react';
import type { UserOnboardingState } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { NavKey } from '../components/layout/Sidebar';
import type { WorkspaceKey } from '../components/layout/Topbar';
import { AboutWorkflowMockup } from '../components/about/AboutWorkflowMockups';
import {
  FemmeSpritePlayer,
  preloadFemmeSprites,
  type FemmeSpriteKey,
} from '../components/onboarding/FemmeSpritePlayer';
import { FEMME_POKE_GAGS } from '../components/onboarding/tutorialData';

interface WorkflowStage {
  id: string;
  titleId: string;
  titleEn: string;
  shortId: string;
  shortEn: string;
  summaryId: string;
  summaryEn: string;
  chipsId: string[];
  chipsEn: string[];
  ctaId: string;
  ctaEn: string;
  navKey: NavKey;
  icon: ComponentType<{ className?: string }>;
  femmeSprite: FemmeSpriteKey;
  femmeIdle: FemmeSpriteKey;
  femmeLineId: string;
  femmeLineEn: string;
}

const WORKFLOW_STAGES: WorkflowStage[] = [
  {
    id: 'triage',
    titleId: '1. Triase Alert',
    titleEn: '1. Alert Triage',
    shortId: 'Triase',
    shortEn: 'Triage',
    summaryId: 'Ringkas alert kembar jadi 6 blok Bento simetris, tinjau di Split-View & Raw JSON, lalu muat ke Form Antrian.',
    summaryEn: 'Collapse duplicate alerts into 6 symmetric Bento blocks, inspect in Split-View & Raw JSON, then load into the Queue Form.',
    chipsId: ['Bento 6 Blok', 'Split-View & Raw JSON', 'Masuk Form'],
    chipsEn: ['6 Bento Blocks', 'Split-View & Raw JSON', 'Load to Form'],
    ctaId: 'Buka Deduplication',
    ctaEn: 'Open Deduplication',
    navKey: 'dedup',
    icon: Layers,
    femmeSprite: 'act_gasp',
    femmeIdle: 'idle_curious',
    femmeLineId: 'Ratusan alert kembar langsung diringkas rapi di sini!',
    femmeLineEn: 'Hundreds of duplicate alerts collapse cleanly right here!',
  },
  {
    id: 'queue',
    titleId: '2. Antrian & Analisis',
    titleEn: '2. Queue & Processing',
    shortId: 'Antrian',
    shortEn: 'Queue',
    summaryId: 'Kirim batch alert dan pantau progres penyusunan laporan langkah demi langkah hingga siap ditinjau.',
    summaryEn: 'Submit alert batches and monitor step-by-step report drafting until it is ready to review.',
    chipsId: ['Submit Batch', 'Pantau Progres', 'Retry Aman'],
    chipsEn: ['Submit Batch', 'Track Progress', 'Safe Retry'],
    ctaId: 'Buka Antrian',
    ctaEn: 'Open Queue',
    navKey: 'queue',
    icon: Inbox,
    femmeSprite: 'act_suggest',
    femmeIdle: 'idle_bounce',
    femmeLineId: 'Tinggal masukkan batch — prosesnya berjalan otomatis.',
    femmeLineEn: 'Drop the batch in and watch it move automatically.',
  },
  {
    id: 'approval',
    titleId: '3. Review & Approval',
    titleEn: '3. Review & Approval',
    shortId: 'Approval',
    shortEn: 'Approval',
    summaryId: 'Periksa pratinjau PDF, sisipkan rekomendasi siap pakai dari Library Saran, revisi bila perlu, lalu setujui.',
    summaryEn: 'Inspect the PDF preview, attach blocks from Recommendation Library, revise if needed, and approve.',
    chipsId: ['SLA Countdown', 'Library Saran', 'Approve / Tolak'],
    chipsEn: ['SLA Countdown', 'Library Blocks', 'Approve / Reject'],
    ctaId: 'Buka Approval',
    ctaEn: 'Open Approval',
    navKey: 'approvals',
    icon: CheckCircle2,
    femmeSprite: 'act_suggest_smug',
    femmeIdle: 'idle_happy',
    femmeLineId: 'Cek dulu sebelum keluar — Library Saran bikin lebih cepat~',
    femmeLineEn: 'Check before shipping — Library blocks save loads of time~',
  },
  {
    id: 'dispatch',
    titleId: '4. Distribusi Laporan',
    titleEn: '4. Report Dispatch',
    shortId: 'Kirim',
    shortEn: 'Dispatch',
    summaryId: 'Setelah disetujui, laporan resmi dikirim. Perlu kirim ulang PDF ke penerima lain? Gunakan Kirim Email.',
    summaryEn: 'Approved reports dispatch automatically. Need a resend or extra recipient? Use Send Email.',
    chipsId: ['PDF Resmi', 'Kirim Ulang', 'Catatan Terkirim'],
    chipsEn: ['Official PDF', 'Resend', 'Dispatch Log'],
    ctaId: 'Buka Kirim Email',
    ctaEn: 'Open Send Email',
    navKey: 'email',
    icon: Mail,
    femmeSprite: 'act_cheers',
    femmeIdle: 'idle_happy',
    femmeLineId: 'Cheers! Laporan resmi siap mendarat di inbox tujuan.',
    femmeLineEn: 'Cheers! The official report is ready for the inbox.',
  },
  {
    id: 'archive',
    titleId: '5. Arsip & Evaluasi',
    titleEn: '5. Archive & Review',
    shortId: 'Arsip',
    shortEn: 'Archive',
    summaryId: 'Cari isi laporan lama, telusuri riwayat IP/CIDR lintas kasus, dan pantau konsistensi kerja tim.',
    summaryEn: 'Search past report text, trace IP/CIDR history across cases, and monitor team consistency.',
    chipsId: ['Riwayat Case', 'Cari Actor', 'Statistik'],
    chipsEn: ['Case History', 'Actor Search', 'Statistics'],
    ctaId: 'Buka Riwayat',
    ctaEn: 'Open History',
    navKey: 'history',
    icon: Search,
    femmeSprite: 'act_win',
    femmeIdle: 'idle_smug',
    femmeLineId: 'Semua jejak tersimpan — investigasi ulang jadi kilat!',
    femmeLineEn: 'Every trail is kept — repeat lookups take seconds!',
  },
];

interface FeatureMapItem {
  key: NavKey;
  labelId: string;
  labelEn: string;
  descId: string;
  descEn: string;
  group: 'ops' | 'sys';
  adminOnly?: boolean;
  icon: ComponentType<{ className?: string }>;
}

const FEATURE_MAP: FeatureMapItem[] = [
  { key: 'queue', labelId: 'Antrian', labelEn: 'Queue', descId: 'Kirim batch alert & pantau status proses.', descEn: 'Submit alert batches and monitor live runs.', group: 'ops', icon: Inbox },
  { key: 'history', labelId: 'Riwayat', labelEn: 'History', descId: 'Cari laporan selesai berdasarkan isi & tanggal.', descEn: 'Search finished reports by text and date.', group: 'ops', icon: Clock },
  { key: 'approvals', labelId: 'Approval', labelEn: 'Approval', descId: 'Tinjau PDF, revisi, dan setujui laporan.', descEn: 'Review PDFs, revise drafts, and approve.', group: 'ops', icon: CheckCircle2 },
  { key: 'stats', labelId: 'Statistik', labelEn: 'Statistics', descId: 'Ringkasan performa shift dan streak tim.', descEn: 'Shift performance metrics and team streaks.', group: 'ops', icon: BarChart3 },
  { key: 'wazuh', labelId: 'Wazuh Hit', labelEn: 'Wazuh Hit', descId: 'Pantau lonjakan dan agregasi alert terbaru.', descEn: 'Track recent alert spikes and counts.', group: 'ops', icon: Activity },
  { key: 'dedup', labelId: 'Deduplication', labelEn: 'Deduplication', descId: 'Bento 6 blok, Split-View JSON & Masuk Form.', descEn: '6 Bento blocks, Split-View JSON & Load to Form.', group: 'ops', icon: Layers },
  { key: 'recommendations', labelId: 'Library Saran', labelEn: 'Recommendation Library', descId: 'Template blok rekomendasi siap pakai.', descEn: 'Reusable recommendation blocks for reports.', group: 'ops', icon: BookMarked },
  { key: 'email', labelId: 'Kirim Email', labelEn: 'Send Email', descId: 'Kirim ulang atau teruskan PDF laporan.', descEn: 'Resend or forward finished PDF reports.', group: 'ops', icon: Mail },
  { key: 'actors', labelId: 'Cari Actor', labelEn: 'Actor Search', descId: 'Lacak IP atau subnet CIDR lintas kasus.', descEn: 'Trace IPs or CIDR subnets across cases.', group: 'sys', icon: Search },
  { key: 'studio', labelId: 'Pipeline Studio', labelEn: 'Pipeline Studio', descId: 'Atur alur proses dan template prompt.', descEn: 'Tune workflow stages and prompt templates.', group: 'sys', adminOnly: true, icon: SlidersHorizontal },
  { key: 'console', labelId: 'Konsol & Health', labelEn: 'Console & Health', descId: 'Cek kesehatan sistem, log & inspeksi step.', descEn: 'Inspect health status, logs, and run steps.', group: 'sys', icon: Terminal },
  { key: 'settings', labelId: 'Pengaturan', labelEn: 'Settings', descId: 'Kelola tenant, node, dan akses pengguna.', descEn: 'Manage tenants, nodes, and user access.', group: 'sys', adminOnly: true, icon: Settings2 },
];

type RoleFilter = 'all' | 'analyst' | 'admin';

export interface AboutViewProps {
  isAdmin: boolean;
  workspace: WorkspaceKey;
  reducedEffects: boolean;
  onboardingState?: UserOnboardingState | null;
  onNavigate: (key: NavKey) => void;
  onStartTutorial: () => void;
}

export function AboutView({
  isAdmin,
  workspace,
  reducedEffects,
  onboardingState,
  onNavigate,
  onStartTutorial,
}: AboutViewProps) {
  const { tx, lang } = useI18n();
  const [activeStep, setActiveStep] = useState(0);
  const [isPlaying, setIsPlaying] = useState(() => !reducedEffects);
  const [roleFilter, setRoleFilter] = useState<RoleFilter>('all');

  // Hero Femme poke & tip state
  const [heroSprite, setHeroSprite] = useState<FemmeSpriteKey>('act_bow');
  const [heroIdle, setHeroIdle] = useState<FemmeSpriteKey>('idle_happy');
  const [heroNonce, setHeroNonce] = useState(0);
  const [pokeIdx, setPokeIdx] = useState(-1);

  // Mini-dock Femme state (reacts to workflow stages, Play/Pause, Admin filter)
  const [dockOverride, setDockOverride] = useState<{
    sprite: FemmeSpriteKey;
    idle: FemmeSpriteKey;
    textId: string;
    textEn: string;
  } | null>(null);
  const [dockNonce, setDockNonce] = useState(0);
  const dockOverrideTimerRef = useRef<number | null>(null);
  const workflowRef = useRef<HTMLElement>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    preloadFemmeSprites([
      'act_bow',
      'idle_happy',
      'act_gasp',
      'idle_curious',
      'act_suggest',
      'idle_bounce',
      'act_suggest_smug',
      'act_cheers',
      'act_win',
      'idle_smug',
      'idle_chill',
      'idle_dance',
      'idle_sideeye',
      'poke_peek',
      'act_yes_wink',
      'poke_flip_shot',
      'idle_blush',
    ]);
  }, []);

  useEffect(() => {
    if (reducedEffects) {
      setIsPlaying(false);
    }
  }, [reducedEffects]);

  useEffect(() => {
    if (!isPlaying || reducedEffects) return;
    const id = window.setInterval(() => {
      setActiveStep((prev) => (prev + 1) % WORKFLOW_STAGES.length);
      setDockNonce((n) => n + 1);
    }, 5200);
    return () => window.clearInterval(id);
  }, [isPlaying, reducedEffects]);

  useEffect(() => {
    return () => {
      if (dockOverrideTimerRef.current !== null) {
        window.clearTimeout(dockOverrideTimerRef.current);
      }
    };
  }, []);

  const flashDock = useCallback(
    (sprite: FemmeSpriteKey, idle: FemmeSpriteKey, textId: string, textEn: string) => {
      if (dockOverrideTimerRef.current !== null) {
        window.clearTimeout(dockOverrideTimerRef.current);
      }
      setDockOverride({ sprite, idle, textId, textEn });
      setDockNonce((n) => n + 1);
      dockOverrideTimerRef.current = window.setTimeout(() => {
        setDockOverride(null);
      }, 3600);
    },
    [],
  );

  const selectStep = useCallback((idx: number, pauseAuto = true) => {
    setActiveStep(idx);
    setDockOverride(null);
    setDockNonce((n) => n + 1);
    if (pauseAuto) setIsPlaying(false);
  }, []);

  const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    let next: number | null = null;
    if (e.key === 'ArrowRight') next = (idx + 1) % WORKFLOW_STAGES.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + WORKFLOW_STAGES.length) % WORKFLOW_STAGES.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = WORKFLOW_STAGES.length - 1;
    if (next !== null) {
      e.preventDefault();
      selectStep(next, true);
      tabRefs.current[next]?.focus();
    }
  };

  const handleTogglePlay = () => {
    const next = !isPlaying;
    setIsPlaying(next);
    if (next) {
      flashDock('idle_dance', 'idle_bounce', 'Lanjut! Alur berputar otomatis lagi~', 'Onward! Auto-cycling the workflow again~');
    } else {
      flashDock('idle_chill', 'idle_chill', 'Dijeda sebentar — klik tahap mana pun sesukamu.', 'Paused for a bit — click any step you like.');
    }
  };

  const handlePokeHero = () => {
    const nextIdx = (pokeIdx + 1) % FEMME_POKE_GAGS.length;
    const gag = FEMME_POKE_GAGS[nextIdx];
    setPokeIdx(nextIdx);
    setHeroSprite(gag.sprite);
    setHeroIdle(gag.sprite === 'idle_blush' ? 'idle_blush' : 'idle_happy');
    setHeroNonce((n) => n + 1);
  };

  const handleRoleFilter = (next: RoleFilter) => {
    setRoleFilter(next);
    if (next === 'admin') {
      flashDock('idle_sideeye', 'idle_smug', 'Area ruang mesin khusus Admin~', 'Admin-only engine room area~');
    } else if (next === 'analyst') {
      flashDock('act_yes_wink', 'idle_happy', 'Menu harian operasional analis.', 'Everyday analyst workspace menus.');
    }
  };

  const stage = WORKFLOW_STAGES[activeStep];
  const heroLine =
    pokeIdx >= 0
      ? tx(FEMME_POKE_GAGS[pokeIdx].textId, FEMME_POKE_GAGS[pokeIdx].textEn)
      : tx(
          'Halo! Aku Femme — klik aku untuk tip cepat, atau mulai tur interaktif langsung di layar asli.',
          'Hi! I am Femme — tap me for a quick tip, or start the live interactive tour.',
        );

  const visibleFeatures = useMemo(() => {
    if (!isAdmin) return FEATURE_MAP.filter((item) => !item.adminOnly);
    if (roleFilter === 'analyst') return FEATURE_MAP.filter((item) => !item.adminOnly);
    if (roleFilter === 'admin') return FEATURE_MAP.filter((item) => item.adminOnly);
    return FEATURE_MAP;
  }, [isAdmin, roleFilter]);

  const analystCount = useMemo(() => FEATURE_MAP.filter((f) => !f.adminOnly).length, []);
  const adminCount = useMemo(() => FEATURE_MAP.filter((f) => f.adminOnly).length, []);

  return (
    <div className="space-y-6 pb-8">
      {/* 1. HERO: WHAT & WHY + FEMME WELCOME GUIDE */}
      <section className="glass-card rounded-2xl p-5 sm:p-7">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          <div className="lg:col-span-7 space-y-5 min-w-0">
            <div className="flex items-center gap-3.5">
              <img
                src="/mecoptera-logo.png"
                alt="Mecoptera"
                width={44}
                height={44}
                className="w-11 h-11 object-contain shrink-0"
              />
              <div className="min-w-0">
                <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-[var(--text)] font-display">
                  {tx('Tentang Mecoptera', 'About Mecoptera')}
                </h1>
              </div>
              {onboardingState?.status === 'completed' && typeof onboardingState.quizScore === 'number' && (
                <span className="ml-auto shrink-0 inline-flex items-center gap-1.5 font-mono-tabular text-xs font-semibold px-2.5 py-1 rounded-full bg-[var(--green-bg)] text-[var(--green)] border border-[var(--green-line)]">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Quiz {onboardingState.quizScore}/{onboardingState.quizTotal ?? 4}
                </span>
              )}
            </div>

            <p className="text-sm sm:text-base text-[var(--text-2)] leading-relaxed max-w-[62ch]">
              {tx(
                'Satu ruang kerja untuk menyaring alert, menyusun laporan insiden, meninjau persetujuan, dan mengirim hasilnya secara rapi.',
                'One workspace to triage alerts, draft incident reports, run approvals, and dispatch finished results cleanly.',
              )}
            </p>

            {/* 3 crisp WHY micro-points (icon + short phrase, zero walls of text) */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {[
                {
                  icon: Zap,
                  title: tx('Cepat', 'Fast'),
                  desc: tx('Alert jadi draf laporan terstruktur otomatis.', 'Alerts turn into structured report drafts.'),
                  tone: 'text-[var(--ws-accent-text)] bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)]',
                },
                {
                  icon: ShieldCheck,
                  title: tx('Terkendali', 'Controlled'),
                  desc: tx('Wajib lewat Approval sebelum laporan keluar.', 'Approval gate checks every report first.'),
                  tone: 'text-[var(--green)] bg-[var(--green-bg)] border-[var(--green-line)]',
                },
                {
                  icon: Eye,
                  title: tx('Terlacak', 'Traceable'),
                  desc: tx('Riwayat case, IP actor & metrik dalam satu tempat.', 'Case archive, IPs & metrics in one view.'),
                  tone: 'text-[var(--amber)] bg-[var(--amber-bg)] border-[var(--amber-line)]',
                },
              ].map((item) => {
                const Icon = item.icon;
                return (
                  <div
                    key={item.title}
                    className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-3 space-y-1.5"
                  >
                    <div className="inline-flex items-center gap-2">
                      <span className={`w-6 h-6 rounded-lg border inline-flex items-center justify-center ${item.tone}`}>
                        <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                      </span>
                      <span className="text-xs font-bold text-[var(--text)]">{item.title}</span>
                    </div>
                    <p className="text-xs text-[var(--muted)] leading-snug">{item.desc}</p>
                  </div>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <button
                type="button"
                onClick={onStartTutorial}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs sm:text-sm font-semibold shadow-sm transition-colors"
              >
                <Sparkles className="w-4 h-4 shrink-0" />
                <span>{tx('Mulai Tutorial Interaktif', 'Start Interactive Tutorial')}</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('queue')}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text)] text-xs sm:text-sm font-semibold transition-colors"
              >
                <span>{tx('Mulai dari Antrian', 'Start from Queue')}</span>
                <ArrowRight className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() =>
                  workflowRef.current?.scrollIntoView({
                    behavior: reducedEffects ? 'auto' : 'smooth',
                    block: 'start',
                  })
                }
                className="px-3 py-2.5 rounded-xl text-xs sm:text-sm font-semibold text-[var(--muted)] hover:text-[var(--text)] transition-colors"
              >
                {tx('Lihat Alur Kerja', 'See Workflow')}
              </button>
            </div>
          </div>

          {/* Right: Femme Welcome Guide Stage */}
          <div className="lg:col-span-5 flex flex-col sm:flex-row lg:flex-col items-center gap-3.5 rounded-2xl border border-[var(--line)] bg-[var(--surface-2)] p-4">
            <FemmeSpritePlayer
              spriteKey={heroSprite}
              idleKey={heroIdle}
              replayNonce={heroNonce}
              size="lg"
              reducedMotion={reducedEffects}
              onClick={handlePokeHero}
              title={tx('Klik Femme untuk tip cepat', 'Click Femme for a quick tip')}
              alt="Femme onboarding guide"
            />
            <div className="w-full rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] px-3.5 py-2.5 text-center space-y-1">
              <p className="text-xs sm:text-[13px] font-medium text-[var(--text)] leading-relaxed">
                {heroLine}
              </p>
              <p className="text-[11px] text-[var(--muted)]">
                {tx(
                  `Workspace aktif: ${workspace.toUpperCase()} · Klik Femme untuk reaksi & tip`,
                  `Active workspace: ${workspace.toUpperCase()} · Tap Femme for reactions & tips`,
                )}
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* 2. CENTERPIECE: ANIMATED 5-STAGE WORKFLOW + MINI UI MOCKUP + FEMME MINI-DOCK */}
      <section ref={workflowRef} className="glass-card rounded-2xl p-5 sm:p-6 space-y-5 scroll-mt-20">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h2 className="text-lg sm:text-xl font-bold tracking-tight text-[var(--text)] font-display">
              {tx('Cara Kerja dalam 5 Tahap', 'How It Works in 5 Steps')}
            </h2>
            <p className="text-xs sm:text-sm text-[var(--muted)]">
              {tx('Klik tiap tahap untuk melihat tampilan mininya.', 'Click any step to preview its mini interface.')}
            </p>
          </div>

          <div className="flex items-center gap-3">
            {/* Compact Femme reaction mini-dock inside the workflow header (zero clash with bottom-right toasts) */}
            <div className="hidden sm:flex items-center gap-2.5 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] pl-1.5 pr-3 py-1 max-w-[270px]">
              <FemmeSpritePlayer
                spriteKey={dockOverride?.sprite ?? stage.femmeSprite}
                idleKey={dockOverride?.idle ?? stage.femmeIdle}
                replayNonce={dockNonce}
                size="sm"
                reducedMotion={reducedEffects}
                alt="Femme workflow companion"
              />
              <span className="text-[11px] leading-snug text-[var(--text-2)]">
                {tx(dockOverride?.textId ?? stage.femmeLineId, dockOverride?.textEn ?? stage.femmeLineEn)}
              </span>
            </div>

            <button
              type="button"
              onClick={handleTogglePlay}
              disabled={reducedEffects}
              title={
                reducedEffects
                  ? tx('Animasi otomatis nonaktif pada Mode Ringan', 'Auto-play disabled in Lite Mode')
                  : undefined
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)] disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{isPlaying ? tx('Jeda', 'Pause') : tx('Putar', 'Play')}</span>
            </button>
          </div>
        </div>

        {/* Interactive Pipeline Rail with Animated SVG Connector */}
        <div className="relative">
          <svg
            aria-hidden="true"
            viewBox="0 0 1000 12"
            preserveAspectRatio="none"
            className="hidden md:block absolute top-7 left-[8%] right-[8%] w-[84%] h-3 pointer-events-none"
          >
            <line
              x1="0"
              y1="6"
              x2="1000"
              y2="6"
              stroke="var(--line-strong)"
              strokeWidth="3"
              strokeLinecap="round"
            />
            <line
              x1="0"
              y1="6"
              x2="1000"
              y2="6"
              stroke="var(--ws-accent)"
              strokeWidth="3"
              strokeLinecap="round"
              strokeDasharray="16 24"
              className={reducedEffects || !isPlaying ? '' : 'about-flow-line'}
              opacity={reducedEffects ? 0.35 : 0.9}
            />
          </svg>

          <div
            role="tablist"
            aria-label={tx('Tahap alur kerja Mecoptera', 'Mecoptera workflow steps')}
            className="relative grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-2.5"
          >
            {WORKFLOW_STAGES.map((st, idx) => {
              const Icon = st.icon;
              const selected = idx === activeStep;
              return (
                <button
                  key={st.id}
                  ref={(el) => {
                    tabRefs.current[idx] = el;
                  }}
                  type="button"
                  role="tab"
                  id={`about-tab-${st.id}`}
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => selectStep(idx, true)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  className={`relative flex flex-col items-center gap-2 rounded-xl px-3 py-3 border text-center transition-colors ${
                    selected
                      ? 'bg-[var(--surface-solid)] border-[var(--ws-accent)] text-[var(--ws-accent-text)] shadow-sm'
                      : 'bg-[var(--surface-2)] border-[var(--line)] text-[var(--text-2)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)]'
                  }`}
                >
                  <span
                    className={`w-9 h-9 rounded-xl border inline-flex items-center justify-center transition-colors ${
                      selected
                        ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)] text-[var(--ws-accent-text)]'
                        : 'bg-[var(--surface-solid)] border-[var(--line)] text-[var(--muted)]'
                    }`}
                  >
                    <Icon className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span className="text-xs font-semibold leading-tight">
                    <span className="font-mono-tabular mr-1">{idx + 1}.</span>
                    {tx(st.shortId, st.shortEn)}
                  </span>
                  {/* Non-color active indicator line (WCAG 1.4.1) */}
                  {selected && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-4 bottom-0 h-[3px] rounded-full bg-[var(--ws-accent)]"
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Active Stage Tabpanel: 1-2 sentences + chips + CTA + live mini UI mockup */}
        <div
          role="tabpanel"
          aria-labelledby={`about-tab-${stage.id}`}
          tabIndex={0}
          className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center pt-1"
        >
          <div className="lg:col-span-5 space-y-4">
            <div className="space-y-2">
              <h3 className="text-base sm:text-lg font-bold text-[var(--text)]">
                {tx(stage.titleId, stage.titleEn)}
              </h3>
              <p className="text-xs sm:text-sm text-[var(--text-2)] leading-relaxed">
                {tx(stage.summaryId, stage.summaryEn)}
              </p>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {(lang === 'en' ? stage.chipsEn : stage.chipsId).map((chip) => (
                <span
                  key={chip}
                  className="px-2.5 py-1 rounded-full text-xs font-medium bg-[var(--surface-2)] border border-[var(--line)] text-[var(--text-2)]"
                >
                  {chip}
                </span>
              ))}
            </div>

            {/* Mobile Femme reaction strip */}
            <div className="flex sm:hidden items-center gap-2.5 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-2">
              <FemmeSpritePlayer
                spriteKey={dockOverride?.sprite ?? stage.femmeSprite}
                idleKey={dockOverride?.idle ?? stage.femmeIdle}
                replayNonce={dockNonce}
                size="sm"
                reducedMotion={reducedEffects}
                alt="Femme workflow companion"
              />
              <span className="text-xs text-[var(--text-2)] leading-snug">
                {tx(dockOverride?.textId ?? stage.femmeLineId, dockOverride?.textEn ?? stage.femmeLineEn)}
              </span>
            </div>

            <button
              type="button"
              onClick={() => onNavigate(stage.navKey)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[var(--ws-accent-soft)] hover:bg-[var(--control-hover)] border border-[var(--ws-accent-line)] text-xs sm:text-sm font-semibold text-[var(--ws-accent-text)] transition-colors"
            >
              <span>{tx(stage.ctaId, stage.ctaEn)}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>

          <div className="lg:col-span-7">
            <AboutWorkflowMockup stepIndex={activeStep} reducedEffects={reducedEffects} />
          </div>
        </div>
      </section>

      {/* 3. ROLE-AWARE FEATURE MAP */}
      <section className="glass-card rounded-2xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h2 className="text-lg sm:text-xl font-bold tracking-tight text-[var(--text)] font-display">
              {tx('Peta Menu Mecoptera', 'Mecoptera Menu Map')}
            </h2>
            <p className="text-xs sm:text-sm text-[var(--muted)]">
              {isAdmin
                ? tx('Pilih kartu untuk langsung membuka menunya.', 'Click any card to jump straight to that menu.')
                : tx('Menampilkan menu operasional yang tersedia untuk peranmu.', 'Showing operational menus available for your role.')}
            </p>
          </div>

          {isAdmin && (
            <div
              role="group"
              aria-label={tx('Filter menu berdasarkan peran', 'Filter menus by role')}
              className="inline-flex items-center p-0.5 gap-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)]"
            >
              {([
                { id: 'all' as const, label: tx(`Semua (${FEATURE_MAP.length})`, `All (${FEATURE_MAP.length})`) },
                { id: 'analyst' as const, label: tx(`Operasi (${analystCount})`, `Ops (${analystCount})`) },
                { id: 'admin' as const, label: tx(`Admin (${adminCount})`, `Admin (${adminCount})`) },
              ]).map((opt) => {
                const active = roleFilter === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleRoleFilter(opt.id)}
                    className={`px-3 py-1.5 rounded-md border text-xs font-semibold transition-colors ${
                      active
                        ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)] shadow-xs'
                        : 'border-transparent text-[var(--muted)] hover:text-[var(--text)]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {visibleFeatures.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onNavigate(item.key)}
                className="group rounded-xl border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] hover:border-[var(--line-strong)] p-3.5 text-left flex items-start gap-3 transition-colors"
              >
                <span className="w-9 h-9 rounded-lg border border-[var(--line)] bg-[var(--surface-solid)] inline-flex items-center justify-center shrink-0 text-[var(--ws-accent-text)]">
                  <Icon className="w-4 h-4" aria-hidden="true" />
                </span>
                <span className="min-w-0 flex-1 space-y-0.5">
                  <span className="flex items-center justify-between gap-2">
                    <span className="text-xs sm:text-sm font-semibold text-[var(--text)] truncate">
                      {tx(item.labelId, item.labelEn)}
                    </span>
                    {item.adminOnly && (
                      <span className="shrink-0 font-mono-tabular text-[10px] font-semibold px-1.5 py-0.5 rounded bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]">
                        ADMIN
                      </span>
                    )}
                  </span>
                  <span className="block text-xs text-[var(--muted)] leading-snug">
                    {tx(item.descId, item.descEn)}
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* 4. QUICK TIPS STRIP */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {[
          {
            icon: Layers,
            title: tx('Workspace ASOC / SOC / POC', 'ASOC / SOC / POC Switch'),
            desc: tx('Pindah lingkungan kerja kapan saja lewat sakelar di kanan atas.', 'Switch environments anytime from the top-right toggle.'),
          },
          {
            icon: Keyboard,
            title: tx('Lompat Cepat Ctrl+K', 'Ctrl+K Quick Jump'),
            desc: tx('Ketik nama menu atau alamat IP / CIDR langsung dari halaman mana saja.', 'Type any menu name or IP / CIDR from anywhere in the app.'),
          },
          {
            icon: Palette,
            title: tx('Tema, Bahasa & Mode Ringan', 'Theme, Language & Lite Mode'),
            desc: tx('Atur Terang/Gelap, ID/EN, dan Mode Ringan per akun di menu Akun.', 'Set Light/Dark, ID/EN, and Lite Mode per account in My Account.'),
          },
        ].map((tip) => {
          const Icon = tip.icon;
          return (
            <div
              key={tip.title}
              className="glass-card rounded-xl p-4 flex items-start gap-3"
            >
              <span className="w-8 h-8 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] inline-flex items-center justify-center shrink-0">
                <Icon className="w-4 h-4" aria-hidden="true" />
              </span>
              <div className="space-y-0.5 min-w-0">
                <h3 className="text-xs sm:text-sm font-semibold text-[var(--text)]">{tip.title}</h3>
                <p className="text-xs text-[var(--muted)] leading-snug">{tip.desc}</p>
              </div>
            </div>
          );
        })}
      </section>
    </div>
  );
}
