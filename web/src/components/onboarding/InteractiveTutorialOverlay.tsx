import { ArrowLeft, ArrowRight, CheckCircle2, Play, RotateCcw, Sparkles, X, XCircle } from 'lucide-react';
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useI18n } from '../../lib/i18n';
import type { NavKey } from '../layout/Sidebar';
import {
  FemmeSpritePlayer,
  preloadFemmeSprites,
  type FemmeSpriteKey,
} from './FemmeSpritePlayer';
import { getTutorialQuiz, getTutorialSteps } from './tutorialData';

interface SpotlightRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

type OverlayPhase = 'tour' | 'quiz' | 'result';

export interface InteractiveTutorialOverlayProps {
  open: boolean;
  isAdmin: boolean;
  activeNav: NavKey;
  reducedEffects: boolean;
  onNavigate: (key: NavKey) => void;
  onEnsureSidebarOpen: () => void;
  onComplete: (result: { quizScore: number; quizTotal: number }) => void;
  onClose: () => void;
}

const PAD = 8;

function computeDialogStyle(
  rect: SpotlightRect | null,
  vw: number,
  vh: number,
  cardH: number,
): React.CSSProperties {
  const margin = 16;
  const cardW = Math.min(440, Math.max(280, vw - margin * 2));
  const maxH = Math.max(220, vh - margin * 2);
  const clampedH = Math.min(Math.max(cardH || 360, 180), maxH);
  const clampTop = (desired: number) => Math.min(Math.max(margin, desired), Math.max(margin, vh - clampedH - margin));
  const clampLeft = (desired: number) => Math.min(Math.max(margin, desired), Math.max(margin, vw - cardW - margin));

  const base: React.CSSProperties = {
    position: 'fixed',
    width: cardW,
    maxWidth: `calc(100vw - ${margin * 2}px)`,
    maxHeight: `calc(100dvh - ${margin * 2}px)`,
    overflowY: 'auto',
  };

  if (!rect) {
    return {
      ...base,
      left: clampLeft((vw - cardW) / 2),
      top: clampTop((vh - clampedH) / 2),
    };
  }

  if (vw < 768) {
    const targetInLowerHalf = rect.top + rect.height / 2 > vh * 0.52;
    return {
      ...base,
      left: clampLeft((vw - cardW) / 2),
      top: targetInLowerHalf ? margin : clampTop(vh - clampedH - margin),
    };
  }

  // Desktop: prefer beside the spotlight (ideal for Sidebar items).
  const spaceRight = vw - (rect.left + rect.width);
  const spaceLeft = rect.left;
  if (spaceRight >= cardW + 28) {
    return {
      ...base,
      left: clampLeft(rect.left + rect.width + 20),
      top: clampTop(rect.top - 24),
    };
  }
  if (spaceLeft >= cardW + 28) {
    return {
      ...base,
      left: clampLeft(rect.left - cardW - 20),
      top: clampTop(rect.top - 24),
    };
  }

  // Tall full-width target (e.g. Bento grid): pick whichever vertical side fits best,
  // or dock cleanly at top-right / bottom-right strictly inside viewport bounds.
  const spaceBelow = vh - (rect.top + rect.height);
  const spaceAbove = rect.top;
  if (spaceBelow >= clampedH + 24) {
    return {
      ...base,
      left: clampLeft(rect.left),
      top: clampTop(rect.top + rect.height + 16),
    };
  }
  if (spaceAbove >= clampedH + 24) {
    return {
      ...base,
      left: clampLeft(rect.left),
      top: clampTop(rect.top - clampedH - 16),
    };
  }
  return {
    ...base,
    left: clampLeft(vw - cardW - 24),
    top: clampTop(vh - clampedH - 24),
  };
}

export function InteractiveTutorialOverlay({
  open,
  isAdmin,
  activeNav,
  reducedEffects,
  onNavigate,
  onEnsureSidebarOpen,
  onComplete,
  onClose,
}: InteractiveTutorialOverlayProps) {
  const { tx } = useI18n();
  const maskId = useId();
  const steps = useMemo(() => getTutorialSteps(isAdmin), [isAdmin]);
  const quiz = useMemo(() => getTutorialQuiz(isAdmin), [isAdmin]);

  const [phase, setPhase] = useState<OverlayPhase>('tour');
  const [stepIdx, setStepIdx] = useState(0);
  const [quizIdx, setQuizIdx] = useState(0);
  const [selectedOption, setSelectedOption] = useState<number | null>(null);
  const [score, setScore] = useState(0);
  const [rect, setRect] = useState<SpotlightRect | null>(null);
  const [viewport, setViewport] = useState(() => ({
    w: typeof window !== 'undefined' ? window.innerWidth : 1280,
    h: typeof window !== 'undefined' ? window.innerHeight : 800,
  }));
  const [replayNonce, setReplayNonce] = useState(0);
  const [cardHeight, setCardHeight] = useState(380);
  const cardRef = useRef<HTMLDivElement | null>(null);
  const targetElRef = useRef<HTMLElement | null>(null);
  const completedRef = useRef(false);

  useLayoutEffect(() => {
    if (!open || !cardRef.current) return;
    const el = cardRef.current;
    const updateH = () => {
      const h = el.getBoundingClientRect().height;
      if (h > 0) setCardHeight(Math.round(h));
    };
    updateH();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(updateH);
    ro.observe(el);
    return () => ro.disconnect();
  }, [open, phase, stepIdx, quizIdx, selectedOption]);

  const currentStep = steps[stepIdx] ?? steps[0];
  const currentQuestion = quiz[quizIdx] ?? quiz[0];

  // Reset state whenever opened fresh.
  useEffect(() => {
    if (!open) return;
    setPhase('tour');
    setStepIdx(0);
    setQuizIdx(0);
    setSelectedOption(null);
    setScore(0);
    setReplayNonce((n) => n + 1);
    completedRef.current = false;
    preloadFemmeSprites([
      'act_bow',
      'act_suggest',
      'act_gasp',
      'act_suggest_smug',
      'act_yes_wink',
      'act_cheers',
      'act_cheers_hype',
      'act_win',
      'act_yes',
      'act_relief',
      'idle_happy',
      'idle_curious',
      'idle_bounce',
      'idle_smug',
      'idle_pout',
      'idle_sideeye',
    ]);
  }, [open]);

  const measureTarget = useCallback(() => {
    setViewport({ w: window.innerWidth, h: window.innerHeight });
    if (phase !== 'tour' || !currentStep?.targetSelector) {
      targetElRef.current = null;
      setRect(null);
      return;
    }
    const el = document.querySelector(currentStep.targetSelector) as HTMLElement | null;
    targetElRef.current = el;
    if (!el) {
      setRect(null);
      return;
    }
    const box = el.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0) {
      setRect(null);
      return;
    }
    setRect({
      top: Math.max(4, box.top - PAD),
      left: Math.max(4, box.left - PAD),
      width: Math.min(window.innerWidth - 8, box.width + PAD * 2),
      height: Math.min(window.innerHeight - 8, box.height + PAD * 2),
    });
  }, [phase, currentStep]);

  // Open sidebar, scroll target into view, and track layout changes.
  useEffect(() => {
    if (!open || phase !== 'tour') return;
    if (currentStep.ensureSidebarOpen) {
      onEnsureSidebarOpen();
    }
    if (currentStep.navigateTo && activeNav !== currentStep.navigateTo && stepIdx > 0) {
      // Soft preview switch only when moving to steps that declare navigateTo.
      onNavigate(currentStep.navigateTo);
    }

    const scrollAndMeasure = () => {
      if (currentStep.targetSelector) {
        const el = document.querySelector(currentStep.targetSelector) as HTMLElement | null;
        if (el) {
          el.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: reducedEffects ? 'auto' : 'smooth' });
        }
      }
      measureTarget();
    };

    const t1 = window.setTimeout(scrollAndMeasure, 80);
    const t2 = window.setTimeout(measureTarget, 280);

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(measureTarget);
      ro.observe(document.documentElement);
      const target = currentStep.targetSelector
        ? (document.querySelector(currentStep.targetSelector) as HTMLElement | null)
        : null;
      if (target) ro.observe(target);
    }

    window.addEventListener('resize', measureTarget);
    window.addEventListener('scroll', measureTarget, true);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
      ro?.disconnect();
      window.removeEventListener('resize', measureTarget);
      window.removeEventListener('scroll', measureTarget, true);
    };
  }, [open, phase, stepIdx, currentStep, measureTarget, onEnsureSidebarOpen, onNavigate, reducedEffects]);

  // Allow safe practice click on the highlighted Sidebar link so user lands on that page before pressing Next.
  useEffect(() => {
    if (!open || phase !== 'tour' || !currentStep.allowClickTarget || !currentStep.targetSelector) return;
    const el = document.querySelector(currentStep.targetSelector) as HTMLElement | null;
    if (!el) return;
    const onPracticeClick = () => {
      setReplayNonce((n) => n + 1);
    };
    el.addEventListener('click', onPracticeClick);
    return () => el.removeEventListener('click', onPracticeClick);
  }, [open, phase, currentStep]);

  const handleNext = useCallback(() => {
    if (phase === 'tour') {
      if (stepIdx < steps.length - 1) {
        setStepIdx((i) => i + 1);
        setReplayNonce((n) => n + 1);
      } else {
        setPhase('quiz');
        setQuizIdx(0);
        setSelectedOption(null);
        setScore(0);
        setReplayNonce((n) => n + 1);
      }
      return;
    }
    if (phase === 'quiz' && selectedOption !== null) {
      if (quizIdx < quiz.length - 1) {
        setQuizIdx((i) => i + 1);
        setSelectedOption(null);
        setReplayNonce((n) => n + 1);
      } else {
        setPhase('result');
        setReplayNonce((n) => n + 1);
        if (!completedRef.current) {
          completedRef.current = true;
          onComplete({ quizScore: score, quizTotal: quiz.length });
        }
      }
    }
  }, [phase, stepIdx, steps.length, quizIdx, quiz.length, selectedOption, score, onComplete]);

  const handleBack = useCallback(() => {
    if (phase === 'tour' && stepIdx > 0) {
      setStepIdx((i) => i - 1);
      setReplayNonce((n) => n + 1);
    }
  }, [phase, stepIdx]);

  // Keyboard controls: Escape to exit, arrows to navigate tour.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (phase === 'tour') {
        if (e.key === 'ArrowRight') {
          e.preventDefault();
          handleNext();
        } else if (e.key === 'ArrowLeft') {
          e.preventDefault();
          handleBack();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, phase, handleNext, handleBack, onClose]);

  const handleAnswer = (idx: number) => {
    if (selectedOption !== null) return;
    setSelectedOption(idx);
    if (idx === currentQuestion.correctIndex) {
      setScore((s) => s + 1);
    }
    setReplayNonce((n) => n + 1);
  };

  if (!open) return null;

  const isLastStep = stepIdx === steps.length - 1;
  const showCutout = phase === 'tour' && rect !== null;
  const dialogStyle = computeDialogStyle(showCutout ? rect : null, viewport.w, viewport.h, cardHeight);

  // Choose active Femme sprite & idle across tour/quiz/result.
  let spriteKey: FemmeSpriteKey = currentStep.spriteKey;
  let idleKey: FemmeSpriteKey = currentStep.idleKey;
  if (phase === 'quiz') {
    if (selectedOption === null) {
      spriteKey = 'idle_curious';
      idleKey = 'idle_curious';
    } else if (selectedOption === currentQuestion.correctIndex) {
      spriteKey = currentQuestion.correctSprite;
      idleKey = 'idle_happy';
    } else {
      spriteKey = currentQuestion.wrongSprite;
      idleKey = 'act_suggest';
    }
  } else if (phase === 'result') {
    if (score === quiz.length) {
      spriteKey = 'act_cheers_hype';
      idleKey = 'idle_dance';
    } else if (score >= 2) {
      spriteKey = 'act_win';
      idleKey = 'idle_happy';
    } else {
      spriteKey = 'act_relief';
      idleKey = 'idle_happy';
    }
  }

  // Build non-blocking click shield strips around the cutout so ONLY the highlighted target can be clicked safely.
  const shieldClickOnlyTarget = showCutout && currentStep.allowClickTarget && rect;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={tx('Tutorial interaktif Mecoptera', 'Interactive Mecoptera tutorial')}
      className="fixed inset-0 z-[70]"
    >
      {/* Darkened SVG spotlight mask */}
      <svg
        className="fixed inset-0 w-full h-full pointer-events-none"
        width={viewport.w}
        height={viewport.h}
        aria-hidden="true"
      >
        <defs>
          <mask id={maskId}>
            <rect x="0" y="0" width="100%" height="100%" fill="white" />
            {showCutout && rect && (
              <rect
                x={rect.left}
                y={rect.top}
                width={rect.width}
                height={rect.height}
                rx="12"
                ry="12"
                fill="black"
              />
            )}
          </mask>
        </defs>
        <rect
          x="0"
          y="0"
          width="100%"
          height="100%"
          fill="rgba(5, 22, 36, 0.72)"
          mask={`url(#${maskId})`}
        />
      </svg>

      {/* Click-blocking backdrop outside cutout (keeps tour read-only and safe) */}
      {shieldClickOnlyTarget && rect ? (
        <>
          <div className="fixed inset-x-0 top-0" style={{ height: rect.top }} aria-hidden="true" />
          <div
            className="fixed inset-x-0 bottom-0"
            style={{ top: rect.top + rect.height }}
            aria-hidden="true"
          />
          <div
            className="fixed left-0"
            style={{ top: rect.top, width: rect.left, height: rect.height }}
            aria-hidden="true"
          />
          <div
            className="fixed right-0"
            style={{ top: rect.top, left: rect.left + rect.width, height: rect.height }}
            aria-hidden="true"
          />
        </>
      ) : (
        <div className="fixed inset-0" aria-hidden="true" />
      )}

      {/* Glowing cutout border ring */}
      {showCutout && rect && (
        <div
          aria-hidden="true"
          className={`fixed pointer-events-none rounded-xl border-2 border-[var(--ws-accent)] ${
            reducedEffects ? '' : 'about-spotlight-ring'
          }`}
          style={{
            top: rect.top,
            left: rect.left,
            width: rect.width,
            height: rect.height,
          }}
        />
      )}

      {/* Game-style dialogue card */}
      <div
        ref={cardRef}
        style={dialogStyle}
        className="z-[72] rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl p-4 sm:p-5 space-y-3.5 text-[var(--text)] about-stage-enter"
      >
        <div className="flex items-start justify-between gap-2">
          <div className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--ws-accent-text)]">
            <Sparkles className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>
              {phase === 'tour'
                ? tx(`Panduan Femme · Langkah ${stepIdx + 1}/${steps.length}`, `Femme Guide · Step ${stepIdx + 1}/${steps.length}`)
                : phase === 'quiz'
                  ? tx(`Quiz Singkat · Soal ${quizIdx + 1}/${quiz.length}`, `Quick Quiz · Question ${quizIdx + 1}/${quiz.length}`)
                  : tx('Hasil Quiz Femme', 'Femme Quiz Results')}
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={tx('Keluar dari tutorial', 'Exit tutorial')}
            className="p-1 -m-1 rounded-lg text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Progress dots */}
        {phase !== 'result' && (
          <div className="flex items-center gap-1" aria-hidden="true">
            {(phase === 'tour' ? steps : quiz).map((item, idx) => {
              const activeIdx = phase === 'tour' ? stepIdx : quizIdx;
              return (
                <span
                  key={item.id}
                  className={`h-1.5 rounded-full transition-all duration-200 ${
                    idx === activeIdx
                      ? 'flex-[2] bg-[var(--ws-accent)]'
                      : idx < activeIdx
                        ? 'flex-1 bg-[var(--green)]'
                        : 'flex-1 bg-[var(--control)]'
                  }`}
                />
              );
            })}
          </div>
        )}

        {/* TOUR PHASE */}
        {phase === 'tour' && (
          <>
            <div className="flex items-start gap-3">
              <FemmeSpritePlayer
                spriteKey={spriteKey}
                idleKey={idleKey}
                replayNonce={replayNonce}
                size="md"
                reducedMotion={reducedEffects}
                alt="Femme guide"
              />
              <div className="min-w-0 flex-1 space-y-1.5">
                <h2 className="text-sm sm:text-base font-bold text-[var(--text)] leading-snug">
                  {tx(currentStep.titleId, currentStep.titleEn)}
                </h2>
                <p className="text-xs sm:text-[13px] text-[var(--text-2)] leading-relaxed">
                  {tx(currentStep.dialogueId, currentStep.dialogueEn)}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-1.5 text-xs">
              <div className="flex items-baseline gap-2 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] px-2.5 py-1.5">
                <span className="shrink-0 font-semibold text-[var(--ws-accent-text)] min-w-[66px]">
                  {tx('Apa', 'What')}
                </span>
                <span className="text-[var(--text-2)]">{tx(currentStep.whatId, currentStep.whatEn)}</span>
              </div>
              <div className="flex items-baseline gap-2 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] px-2.5 py-1.5">
                <span className="shrink-0 font-semibold text-[var(--green)] min-w-[66px]">
                  {tx('Untuk apa', 'Why')}
                </span>
                <span className="text-[var(--text-2)]">{tx(currentStep.whyId, currentStep.whyEn)}</span>
              </div>
              <div className="flex items-baseline gap-2 rounded-lg bg-[var(--surface-2)] border border-[var(--line)] px-2.5 py-1.5">
                <span className="shrink-0 font-semibold text-[var(--amber)] min-w-[66px]">
                  {tx('Cara pakai', 'How')}
                </span>
                <span className="text-[var(--text-2)]">{tx(currentStep.howId, currentStep.howEn)}</span>
              </div>
            </div>

            {currentStep.actionHintId && (
              <p className="text-[11px] font-medium text-[var(--muted)]">
                {tx(currentStep.actionHintId, currentStep.actionHintEn || currentStep.actionHintId)}
              </p>
            )}

            <div className="flex items-center justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={handleBack}
                disabled={stepIdx === 0}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[var(--line)] bg-[var(--control)] text-xs font-semibold text-[var(--text-2)] hover:bg-[var(--control-hover)] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>{tx('Sebelumnya', 'Back')}</span>
              </button>

              <div className="flex items-center gap-2">
                {isLastStep && (
                  <button
                    type="button"
                    onClick={() => {
                      if (!completedRef.current) {
                        completedRef.current = true;
                        onComplete({ quizScore: 0, quizTotal: quiz.length });
                      }
                      onClose();
                    }}
                    className="px-3 py-2 rounded-lg border border-[var(--line)] text-xs font-semibold text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] transition-colors"
                  >
                    {tx('Lewati Quiz', 'Skip Quiz')}
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleNext}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold transition-colors"
                >
                  <span>
                    {isLastStep ? tx('Mulai Quiz (4 Soal)', 'Start Quiz (4 Questions)') : tx('Lanjut', 'Next')}
                  </span>
                  {isLastStep ? <Play className="w-3.5 h-3.5" /> : <ArrowRight className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          </>
        )}

        {/* QUIZ PHASE */}
        {phase === 'quiz' && (
          <>
            <div className="flex items-start gap-3">
              <FemmeSpritePlayer
                spriteKey={spriteKey}
                idleKey={idleKey}
                replayNonce={replayNonce}
                size="md"
                reducedMotion={reducedEffects}
                alt="Femme quiz reaction"
              />
              <div className="min-w-0 flex-1 space-y-1">
                <h2 className="text-sm sm:text-base font-bold text-[var(--text)] leading-snug">
                  {tx(currentQuestion.promptId, currentQuestion.promptEn)}
                </h2>
                {selectedOption !== null && (
                  <p
                    className={`text-xs font-medium leading-relaxed ${
                      selectedOption === currentQuestion.correctIndex ? 'text-[var(--green)]' : 'text-[var(--rose)]'
                    }`}
                  >
                    {selectedOption === currentQuestion.correctIndex
                      ? tx('Benar! ', 'Correct! ')
                      : tx('Kurang tepat — ', 'Not quite — ')}
                    <span className="text-[var(--text-2)]">
                      {tx(currentQuestion.explainId, currentQuestion.explainEn)}
                    </span>
                  </p>
                )}
              </div>
            </div>

            <div className="space-y-2">
              {currentQuestion.options.map((opt, idx) => {
                const picked = selectedOption === idx;
                const isCorrect = idx === currentQuestion.correctIndex;
                let cls =
                  'border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text)]';
                if (selectedOption !== null) {
                  if (isCorrect) {
                    cls = 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)] font-semibold';
                  } else if (picked) {
                    cls = 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] font-semibold';
                  } else {
                    cls = 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--muted)] opacity-70';
                  }
                }
                return (
                  <button
                    key={opt.labelEn}
                    type="button"
                    disabled={selectedOption !== null}
                    onClick={() => handleAnswer(idx)}
                    className={`w-full px-3.5 py-2.5 rounded-xl border text-left text-xs sm:text-[13px] flex items-center justify-between gap-2 transition-colors disabled:cursor-default ${cls}`}
                  >
                    <span>{tx(opt.labelId, opt.labelEn)}</span>
                    {selectedOption !== null && isCorrect && (
                      <CheckCircle2 className="w-4 h-4 shrink-0 text-[var(--green)]" />
                    )}
                    {selectedOption !== null && picked && !isCorrect && (
                      <XCircle className="w-4 h-4 shrink-0 text-[var(--rose)]" />
                    )}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center justify-between gap-2 pt-1">
              <span className="font-mono-tabular text-xs text-[var(--muted)]">
                {tx(`Skor sementara: ${score}/${quiz.length}`, `Score so far: ${score}/${quiz.length}`)}
              </span>
              <button
                type="button"
                disabled={selectedOption === null}
                onClick={handleNext}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              >
                <span>
                  {quizIdx < quiz.length - 1
                    ? tx('Soal Berikutnya', 'Next Question')
                    : tx('Lihat Hasil', 'See Results')}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </>
        )}

        {/* RESULT PHASE */}
        {phase === 'result' && (
          <div className="space-y-4">
            <div className="flex items-center gap-4">
              <FemmeSpritePlayer
                spriteKey={spriteKey}
                idleKey={idleKey}
                replayNonce={replayNonce}
                size="md"
                reducedMotion={reducedEffects}
                alt="Femme quiz celebration"
              />
              <div className="space-y-1 min-w-0">
                <div className="font-mono-tabular text-2xl font-bold text-[var(--text)]">
                  {score} / {quiz.length}
                </div>
                <p className="text-xs sm:text-[13px] text-[var(--text-2)] leading-relaxed">
                  {score === quiz.length
                    ? tx(
                        'Sempurna! Kamu sudah siap menangani alur kerja Mecoptera dengan lancar.',
                        'Perfect score! You are ready to run Mecoptera smoothly.',
                      )
                    : score >= 2
                      ? tx(
                          'Mantap! Dasarnya sudah kuat — kalau ragu, cek ulang di menu Tentang kapan saja.',
                          'Nice job! Solid grasp — revisit the About page anytime you need a refresher.',
                        )
                      : tx(
                          'Tidak masalah! Santai saja, coba ulangi quiz atau jelajahi halaman Tentang pelan-pelan.',
                          'No worries! Retake the quiz or browse the About page at your own pace.',
                        )}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setPhase('quiz');
                  setQuizIdx(0);
                  setSelectedOption(null);
                  setScore(0);
                  completedRef.current = false;
                  setReplayNonce((n) => n + 1);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[var(--line)] bg-[var(--control)] hover:bg-[var(--control-hover)] text-xs font-semibold text-[var(--text-2)] transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>{tx('Ulangi Quiz', 'Retake Quiz')}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  onNavigate('about');
                  onClose();
                }}
                className="px-3 py-2 rounded-lg border border-[var(--line)] text-xs font-semibold text-[var(--text-2)] hover:bg-[var(--surface-hover)] transition-colors"
              >
                {tx('Lihat About', 'Open About')}
              </button>
              <button
                type="button"
                onClick={() => {
                  onNavigate('queue');
                  onClose();
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold transition-colors"
              >
                <span>{tx('Mulai Kerja', 'Start Working')}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
