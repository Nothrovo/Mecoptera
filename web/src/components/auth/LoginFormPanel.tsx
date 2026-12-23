import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Moon,
  Sun,
  User,
  WifiOff,
  X,
} from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { login, type AuthUser } from '../../lib/api';
import { LanguageToggle, useI18n } from '../../lib/i18n';
import { MecopteraIcon } from '../ui/BrandIcons';

export interface LoginPanelHealth {
  status: 'checking' | 'online' | 'offline';
  sandboxMode: boolean;
}

interface LoginFormPanelProps {
  onSuccess: (user: AuthUser) => void;
  theme: 'light' | 'dark';
  onToggleTheme?: () => void;
  healthStatus?: LoginPanelHealth;
  sessionNotice?: string | null;
  onDismissSessionNotice?: () => void;
  onTypingActivity: () => void;
}

export function LoginFormPanel({
  onSuccess,
  theme,
  onToggleTheme,
  healthStatus,
  sessionNotice,
  onDismissSessionNotice,
  onTypingActivity,
}: LoginFormPanelProps) {
  const { tx } = useI18n();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [keepSession, setKeepSession] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await login(username.trim(), password, keepSession);
      onSuccess(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : tx('Login gagal', 'Login failed'));
    } finally {
      setLoading(false);
    }
  };

  const statusText =
    healthStatus?.status === 'online'
      ? healthStatus.sandboxMode
        ? 'SANDBOX'
        : 'ONLINE'
      : healthStatus?.status === 'offline'
        ? 'OFFLINE'
        : tx('CEK...', 'CHECKING...');

  const statusTone =
    healthStatus?.status === 'online'
      ? healthStatus.sandboxMode
        ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
        : 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
      : healthStatus?.status === 'offline'
        ? 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
        : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--muted)]';

  return (
    <aside className="lg:col-span-5 relative z-10 order-1 lg:order-2 flex flex-col justify-between p-6 sm:p-8 lg:p-10 bg-[var(--surface-solid)] border-b lg:border-b-0 lg:border-l border-[var(--line)]">
      {/* Top Bar: Brand + Live Status + Controls */}
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] flex items-center justify-center text-[var(--ws-accent-text)] shrink-0">
            <MecopteraIcon className="w-5 h-5" />
          </div>
          <span className="font-display text-sm font-bold tracking-[0.16em] uppercase text-[var(--text)] truncate">
            MECOPTERA
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span
            className={`hidden sm:inline-flex items-center gap-1.5 h-8 px-2.5 rounded-full border text-[11px] font-mono-tabular font-semibold ${statusTone}`}
          >
            {healthStatus?.status === 'online' ? (
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            ) : healthStatus?.status === 'offline' ? (
              <WifiOff className="w-3.5 h-3.5 shrink-0" />
            ) : null}
            {statusText}
          </span>
          <LanguageToggle compact />
          {onToggleTheme && (
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={tx('Ganti tema tampilan', 'Toggle display theme')}
              title={theme === 'light' ? tx('Mode Gelap', 'Dark Mode') : tx('Mode Terang', 'Light Mode')}
              className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] transition-colors shrink-0"
            >
              {theme === 'light' ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
            </button>
          )}
        </div>
      </div>

      {/* Center Form */}
      <div className="w-full max-w-sm mx-auto my-8 lg:my-0 space-y-6">
        <div className="space-y-1.5">
          <p className="text-[11px] font-mono-tabular font-semibold tracking-[0.14em] uppercase text-[var(--ws-accent-text)]">
            {tx('AKSES OPERATOR', 'OPERATOR ACCESS')}
          </p>
          <h1 className="font-display text-2xl sm:text-[26px] font-bold tracking-tight text-[var(--text)]">
            {tx('Masuk ke konsol', 'Sign in to workspace')}
          </h1>
          <p className="text-sm text-[var(--muted)] leading-relaxed">
            {tx(
              'Masukkan akun analis atau admin Mecoptera Anda untuk mengakses konsol operasi SOC.',
              'Enter your Mecoptera analyst or admin credentials to access the SOC operations console.',
            )}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {sessionNotice && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] px-3.5 py-2.5 text-xs flex items-start gap-2.5"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="flex-1 leading-relaxed font-medium">{sessionNotice}</span>
              {onDismissSessionNotice && (
                <button
                  type="button"
                  onClick={onDismissSessionNotice}
                  aria-label={tx('Tutup pemberitahuan', 'Dismiss notice')}
                  className="p-0.5 rounded hover:bg-black/10 transition-colors shrink-0"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] px-3.5 py-2.5 text-xs font-medium"
            >
              {error}
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="mecoptera-username" className="block text-xs font-semibold text-[var(--text-2)]">
              Username
            </label>
            <div className="relative">
              <User
                aria-hidden="true"
                className="w-4 h-4 text-[var(--muted)] pointer-events-none absolute left-3 top-1/2 -translate-y-1/2"
              />
              <input
                id="mecoptera-username"
                name="username"
                type="text"
                autoComplete="username"
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                required
                value={username}
                onFocus={onTypingActivity}
                onKeyDown={onTypingActivity}
                onChange={(e) => {
                  onTypingActivity();
                  setUsername(e.target.value);
                }}
                placeholder={tx('Masukkan username', 'Enter username')}
                className="w-full h-[44px] pl-10 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-sm text-[var(--text)] placeholder:text-[var(--muted)]/80 focus:border-[var(--ws-accent)] transition-colors"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="mecoptera-password" className="block text-xs font-semibold text-[var(--text-2)]">
              Password
            </label>
            <div className="relative">
              <Lock
                aria-hidden="true"
                className="w-4 h-4 text-[var(--muted)] pointer-events-none absolute left-3 top-1/2 -translate-y-1/2"
              />
              <input
                id="mecoptera-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                required
                value={password}
                onFocus={onTypingActivity}
                onKeyDown={onTypingActivity}
                onChange={(e) => {
                  onTypingActivity();
                  setPassword(e.target.value);
                }}
                placeholder={tx('Masukkan password', 'Enter password')}
                className="w-full h-[44px] pl-10 pr-11 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-sm text-[var(--text)] placeholder:text-[var(--muted)]/80 focus:border-[var(--ws-accent)] transition-colors"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? tx('Sembunyikan password', 'Hide password') : tx('Tampilkan password', 'Show password')}
                aria-pressed={showPassword}
                className="absolute right-1 top-1/2 -translate-y-1/2 w-10 h-10 inline-flex items-center justify-center rounded-md text-[var(--muted)] hover:text-[var(--text)] transition-colors"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          <label className="flex items-start gap-2.5 pt-1 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={keepSession}
              onChange={(e) => {
                onTypingActivity();
                setKeepSession(e.target.checked);
              }}
              className="mt-0.5 w-4 h-4 rounded border-[var(--line-strong)] accent-[var(--primary-bg)] shrink-0"
            />
            <span className="text-xs leading-snug">
              <span className="block font-semibold text-[var(--text)]">
                Keep session active
              </span>
              <span className="block text-[var(--muted)] mt-0.5">
                {keepSession
                  ? tx(
                      'Sesi tetap aktif maksimal 8 jam sebelum perlu login ulang.',
                      'Session stays active up to 8 hours before re-authentication.',
                    )
                  : tx(
                      'Logout otomatis setelah 30 menit idle atau browser ditutup.',
                      'Auto-logout after 30 minutes idle or when browser closes.',
                    )}
              </span>
            </span>
          </label>

          <button
            type="submit"
            disabled={loading}
            className="w-full h-[46px] mt-2 inline-flex items-center justify-center gap-2 px-4 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-sm font-semibold transition-colors disabled:opacity-60"
          >
            <span>{loading ? tx('Memverifikasi...', 'Verifying...') : tx('Masuk', 'Sign In')}</span>
            {!loading && <ArrowRight className="w-4 h-4" />}
          </button>
        </form>
      </div>

      {/* Minimal Security Footer */}
      <div className="flex items-center justify-between gap-2 pt-4 border-t border-[var(--line)] text-[11px] font-mono-tabular text-[var(--muted)]">
        <span>Session Auth · RBAC</span>
        <span className="sm:hidden">{statusText}</span>
        <span className="hidden sm:inline">{tx('Validasi Sesi Server', 'Server-Enforced Expiry')}</span>
      </div>
    </aside>
  );
}
