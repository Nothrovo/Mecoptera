import { Eye, EyeOff, LogIn, ShieldCheck } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { login, type AuthUser } from '../../lib/api';

export function LoginView({ onSuccess }: { onSuccess: (user: AuthUser) => void }) {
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
      setError(err instanceof Error ? err.message : 'Login gagal');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-dvh bg-transparent flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl glass-card overflow-hidden">
        <div className="px-6 py-5 bg-[var(--surface-2)] border-b border-[var(--line)] flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[var(--ws-accent-soft)] border border-[var(--ws-accent-line)] flex items-center justify-center text-[var(--ws-accent-text)]">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-[var(--text)]">Mecoptera</h1>
            <p className="text-xs text-[var(--muted)]">Unified ASOC &amp; SOC Automation Console</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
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
              placeholder="analis / admin"
              className="w-full px-3 py-2 rounded-lg border border-[var(--line-strong)] bg-[var(--bg)] text-sm text-[var(--text)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] focus:ring-2 focus:ring-[var(--ws-accent)]"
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
                className="w-full pl-3 pr-10 py-2 rounded-lg border border-[var(--line-strong)] bg-[var(--bg)] text-sm text-[var(--text)] focus-visible:outline-2 focus-visible:outline-[var(--ws-accent)] focus:ring-2 focus:ring-[var(--ws-accent)]"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Sembunyikan password' : 'Tampilkan password'}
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
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-sm font-semibold transition-colors disabled:opacity-60"
          >
            <LogIn className="w-4 h-4" />
            {loading ? 'Memverifikasi...' : 'Masuk ke Mecoptera'}
          </button>
        </form>
      </div>
    </div>
  );
}
