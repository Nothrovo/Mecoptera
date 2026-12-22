import {
  Activity,
  CheckCircle2,
  Eye,
  EyeOff,
  GitBranch,
  Layers,
  LogIn,
  Moon,
  Sun,
} from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { login, type AuthUser } from '../../lib/api';
import { LanguageToggle, useI18n } from '../../lib/i18n';
import { MecopteraIcon } from '../ui/BrandIcons';

export interface LoginHealthStatus {
  status: 'checking' | 'online' | 'offline';
  sandboxMode: boolean;
}

export function LoginView({
  onSuccess,
  theme = 'dark',
  onToggleTheme,
  healthStatus,
}: {
  onSuccess: (user: AuthUser) => void;
  theme?: 'light' | 'dark';
  onToggleTheme?: () => void;
  healthStatus?: LoginHealthStatus;
}) {
  const { tx } = useI18n();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await login(username.trim(), password);
      onSuccess(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : tx('Login gagal', 'Login failed'));
    } finally {
      setLoading(false);
    }
  };

  const healthLabel =
    healthStatus?.status === 'online'
      ? healthStatus.sandboxMode
        ? 'Backend Online (Sandbox)'
        : 'Backend Online'
      : healthStatus?.status === 'offline'
        ? tx('Backend Tidak Terjangkau', 'Backend Unreachable')
        : tx('Memeriksa Status Layanan...', 'Checking Service Status...');

  const healthToneCls =
    healthStatus?.status === 'online'
      ? healthStatus.sandboxMode
        ? 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]'
        : 'border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
      : healthStatus?.status === 'offline'
        ? 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]'
        : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--muted)]';

  return (
    <div className="min-h-dvh bg-transparent flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-4xl rounded-2xl glass-card overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        {/* Left Portal Column: Identity, Real Capabilities & Live Health */}
        <section className="lg:col-span-7 p-6 sm:p-8 bg-[var(--surface-2)] border-b lg:border-b-0 lg:border-r border-[var(--line)] flex flex-col justify-between gap-6">
          <div className="space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="w-11 h-11 rounded-xl bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] flex items-center justify-center text-[var(--ws-accent-text)] shrink-0">
                  <MecopteraIcon className="w-6 h-6" />
                </div>
                <div>
                  <h1 className="text-xl font-bold tracking-tight text-[var(--text)] font-display">Mecoptera</h1>
                  <p className="text-xs text-[var(--muted)]">Unified ASOC, SOC &amp; POC Automation Console</p>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <LanguageToggle compact />
                {onToggleTheme && (
                  <button
                    type="button"
                    onClick={onToggleTheme}
                    aria-label={tx('Ganti tema tampilan', 'Toggle display theme')}
                    title={theme === 'light' ? tx('Mode Gelap', 'Dark Mode') : tx('Mode Terang', 'Light Mode')}
                    className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] transition-colors shrink-0"
                  >
                    {theme === 'light' ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
                  </button>
                )}
              </div>
            </div>

            <p className="text-sm text-[var(--text-2)] leading-relaxed">
              {tx(
                'Konsol operasional terpadu untuk triase alert Wazuh, enrichment intelijen IP, generasi laporan 3-tahap AI, hingga approval dan pengiriman ke DFIR-IRIS, Email PDF, Drive, dan Sheets.',
                'Unified operations console for Wazuh alert triage, IP intelligence enrichment, 3-stage AI report generation, approval workflows, and delivery to DFIR-IRIS, PDF Email, Drive, and Sheets.',
              )}
            </p>

            <div className="space-y-2.5">
              <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-3 flex items-start gap-3">
                <div className="w-8 h-8 rounded-lg bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] flex items-center justify-center text-[var(--ws-accent-text)] shrink-0">
                  <Layers className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold text-[var(--text)]">
                    {tx('Isolasi Multi-Workspace (ASOC, SOC, POC)', 'Multi-Workspace Isolation (ASOC, SOC, POC)')}
                  </div>
                  <p className="text-xs text-[var(--muted)] mt-0.5">
                    {tx(
                      'Tenant, counter tiket, integrasi DFIR-IRIS, dan penyimpanan terpisah per ruang kerja.',
                      'Separate tenants, ticket counters, DFIR-IRIS integrations, and storage per workspace.',
                    )}
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-3 flex items-start gap-3">
                <div className="w-8 h-8 rounded-lg bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] flex items-center justify-center text-[var(--ws-accent-text)] shrink-0">
                  <GitBranch className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold text-[var(--text)]">
                    {tx('Pipeline 3-Tahap & Approval Workbench', '3-Stage Pipeline & Approval Workbench')}
                  </div>
                  <p className="text-xs text-[var(--muted)] mt-0.5">
                    {tx(
                      'Flowchart eksekusi, revisi AI multi-seksi, pratinjau PDF Gotenberg, dan audit trail penuh.',
                      'Execution flowchart, multi-section AI revision, Gotenberg PDF preview, and full audit trail.',
                    )}
                  </p>
                </div>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[var(--line)] text-xs">
            <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border font-mono-tabular font-semibold ${healthToneCls}`}>
              {healthStatus?.status === 'online' ? (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <Activity className="w-3.5 h-3.5 shrink-0" />
              )}
              {healthLabel}
            </span>
            <span className="font-mono-tabular text-[var(--muted)]">Session Auth · RBAC</span>
          </div>
        </section>

        {/* Right Form Column: Ready immediately with zero extra click */}
        <section className="lg:col-span-5 p-6 sm:p-8 flex flex-col justify-center">
          <div className="mb-5">
            <h2 className="text-base font-bold text-[var(--text)] font-display">{tx('Masuk ke Konsol', 'Sign in to Console')}</h2>
            <p className="text-xs text-[var(--muted)] mt-0.5">
              {tx('Gunakan akun analis atau admin Mecoptera Anda.', 'Use your Mecoptera analyst or admin account.')}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div role="alert" className="rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] px-3 py-2 text-xs">
                {error}
              </div>
            )}

            <div className="space-y-1.5">
              <label htmlFor="diptera-username" className="block text-xs font-semibold text-[var(--text-2)]">
                Username
              </label>
              <input
                id="diptera-username"
                name="username"
                type="text"
                autoComplete="username"
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={tx('analis / admin', 'analyst / admin')}
                className="w-full h-[40px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-sm text-[var(--text)]"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="diptera-password" className="block text-xs font-semibold text-[var(--text-2)]">
                Password
              </label>
              <div className="relative">
                <input
                  id="diptera-password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full h-[40px] pl-3 pr-10 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-sm text-[var(--text)]"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? tx('Sembunyikan password', 'Hide password') : tx('Tampilkan password', 'Show password')}
                  aria-pressed={showPassword}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded-md text-[var(--muted)] hover:text-[var(--text)]"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full h-[42px] inline-flex items-center justify-center gap-2 px-4 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-sm font-semibold transition-colors disabled:opacity-60"
            >
              <LogIn className="w-4 h-4" />
              {loading ? tx('Memverifikasi...', 'Verifying...') : tx('Masuk ke Mecoptera', 'Sign in to Mecoptera')}
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
