import { BookOpen, Play, X } from 'lucide-react';
import { useI18n } from '../../lib/i18n';
import { NativeDialog } from '../ui/Primitives';
import { FemmeSpritePlayer } from './FemmeSpritePlayer';

export interface FirstTimeOnboardingModalProps {
  open: boolean;
  displayName: string;
  reducedEffects: boolean;
  onStartTutorial: () => void;
  onReadAbout: () => void;
  onDismiss: () => void;
}

export function FirstTimeOnboardingModal({
  open,
  displayName,
  reducedEffects,
  onStartTutorial,
  onReadAbout,
  onDismiss,
}: FirstTimeOnboardingModalProps) {
  const { tx } = useI18n();
  const firstName = displayName.trim().split(/\s+/)[0] || displayName || 'Analyst';

  return (
    <NativeDialog
      open={open}
      onClose={onDismiss}
      ariaLabel={tx('Selamat datang di Mecoptera', 'Welcome to Mecoptera')}
      panelClassName="w-full max-w-lg rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl p-5 sm:p-6 text-[var(--text)]"
    >
      <div className="space-y-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-4 min-w-0">
            <FemmeSpritePlayer
              spriteKey="act_bow"
              idleKey="idle_happy"
              size="md"
              reducedMotion={reducedEffects}
              alt="Femme welcome"
            />
            <div className="min-w-0 space-y-1">
              <h2 className="text-lg font-bold tracking-tight text-[var(--text)] font-display">
                {tx(`Halo, ${firstName}!`, `Hello, ${firstName}!`)}
              </h2>
              <p className="text-xs sm:text-sm text-[var(--text-2)] leading-relaxed">
                {tx(
                  'Baru pertama kali di Mecoptera? Aku Femme — mau ikut tur interaktif singkat atau baca ringkasan About dulu?',
                  'First time in Mecoptera? I am Femme — want a quick interactive tour or browse the About overview first?',
                )}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onDismiss}
            aria-label={tx('Tutup', 'Close')}
            className="p-1 -m-1 rounded-lg text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5">
          <button
            type="button"
            onClick={onStartTutorial}
            className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs sm:text-sm font-semibold transition-colors"
          >
            <Play className="w-4 h-4 shrink-0" />
            <span>{tx('Mulai Tutorial Interaktif', 'Start Interactive Tutorial')}</span>
          </button>
          <button
            type="button"
            onClick={onReadAbout}
            className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text)] text-xs sm:text-sm font-semibold transition-colors"
          >
            <BookOpen className="w-4 h-4 shrink-0" />
            <span>{tx('Baca Halaman About', 'Read About Page')}</span>
          </button>
        </div>

        <div className="flex items-center justify-between gap-2 pt-1 border-t border-[var(--line)]">
          <span className="text-xs text-[var(--muted)]">
            {tx('Bisa dibuka ulang kapan saja di menu Tentang (bawah Sidebar).', 'Reopen anytime from About at the bottom of the Sidebar.')}
          </span>
          <button
            type="button"
            onClick={onDismiss}
            className="shrink-0 text-xs font-semibold text-[var(--muted)] hover:text-[var(--text)] transition-colors"
          >
            {tx('Langsung kerja', 'Skip for now')}
          </button>
        </div>
      </div>
    </NativeDialog>
  );
}
