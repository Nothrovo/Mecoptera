import { Camera, KeyRound, Palette, Trash2, User, X } from 'lucide-react';
import { useId, useRef, useState, type FormEvent } from 'react';
import { avatarUrlForUser, changePassword, deleteAvatar, uploadAvatar, type AuthUser } from '../../lib/api';
import type { WorkspaceThemeKey } from '../../lib/workspaceTheme';
import { useI18n } from '../../lib/i18n';
import { WorkspaceAppearancePanel } from '../settings/WorkspaceAppearancePanel';
import { NativeDialog, UserAvatar, type ToastItem } from '../ui/Primitives';

interface AccountModalProps {
  open: boolean;
  onClose: () => void;
  user: AuthUser;
  activeWorkspace: WorkspaceThemeKey;
  isDark: boolean;
  reducedEffects: boolean;
  onToggleReducedEffects: () => void;
  onSwitchWorkspace: (ws: WorkspaceThemeKey) => void;
  onUserRefreshed: () => void;
  onToast: (tone: ToastItem['tone'], text: string) => void;
}

async function resizeImageToDataUrl(file: File): Promise<string> {
  const bitmap = await createImageBitmap(file);
  const maxDim = 256;
  const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
  const w = Math.max(1, Math.round(bitmap.width * scale));
  const h = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas tidak tersedia');
  ctx.drawImage(bitmap, 0, 0, w, h);
  return canvas.toDataURL('image/webp', 0.88);
}

export function AccountModal({
  open,
  onClose,
  user,
  activeWorkspace,
  isDark,
  reducedEffects,
  onToggleReducedEffects,
  onSwitchWorkspace,
  onUserRefreshed,
  onToast,
}: AccountModalProps) {
  const { tx } = useI18n();
  const titleId = useId();
  const curPassId = useId();
  const newPassId = useId();
  const confPassId = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const [modalTab, setModalTab] = useState<'account' | 'appearance'>('account');
  const [busyAvatar, setBusyAvatar] = useState(false);
  const [busyPassword, setBusyPassword] = useState(false);
  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confPass, setConfPass] = useState('');

  const handleUpload = async (file?: File) => {
    if (!file) return;
    setBusyAvatar(true);
    try {
      const dataUrl = await resizeImageToDataUrl(file);
      await uploadAvatar(dataUrl);
      onToast('success', tx('Foto profil berhasil diperbarui', 'Profile photo updated'));
      onUserRefreshed();
    } catch (e) {
      onToast('error', (e as Error).message);
    } finally {
      setBusyAvatar(false);
    }
  };

  const handleDeleteAvatar = async () => {
    setBusyAvatar(true);
    try {
      await deleteAvatar();
      onToast('success', tx('Foto profil dihapus', 'Profile photo removed'));
      onUserRefreshed();
    } catch (e) {
      onToast('error', (e as Error).message);
    } finally {
      setBusyAvatar(false);
    }
  };

  const handlePassword = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!curPass || !newPass) {
      onToast('error', tx('Password lama dan password baru wajib diisi', 'Current password and new password are required'));
      return;
    }
    if (newPass.length < 8) {
      onToast('error', tx('Password baru minimal 8 karakter', 'New password must be at least 8 characters'));
      return;
    }
    if (newPass !== confPass) {
      onToast('error', tx('Konfirmasi password baru tidak cocok', 'New password confirmation does not match'));
      return;
    }
    setBusyPassword(true);
    try {
      await changePassword(curPass, newPass);
      setCurPass('');
      setNewPass('');
      setConfPass('');
      onToast('success', tx('Password berhasil diubah', 'Password updated successfully'));
    } catch (err) {
      onToast('error', (err as Error).message);
    } finally {
      setBusyPassword(false);
    }
  };

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      ariaLabelledBy={titleId}
      panelClassName={`w-full ${modalTab === 'appearance' ? 'max-w-3xl max-h-[90dvh]' : 'max-w-md'} rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden flex flex-col`}
    >
      <div className="px-5 py-3.5 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between gap-3 shrink-0">
        <div>
          <h1 id={titleId} className="text-base font-bold text-[var(--text)] font-display">
            {tx('Akun Saya', 'My Account')}
          </h1>
          <p className="text-xs text-[var(--muted)]">{tx('Foto profil, keamanan & tema pribadi akun Anda', 'Profile photo, security & personal account theme')}</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label={tx('Tutup dialog akun', 'Close account dialog')}
          className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="px-5 pt-3 pb-2 border-b border-[var(--line)] bg-[var(--surface)] flex items-center gap-1.5 shrink-0">
        <button
          type="button"
          onClick={() => setModalTab('account')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
            modalTab === 'account'
              ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)] text-[var(--ws-accent-text)]'
              : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]'
          }`}
        >
          <User className="w-3.5 h-3.5" />
          Profil &amp; Password
        </button>
        <button
          type="button"
          onClick={() => setModalTab('appearance')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
            modalTab === 'appearance'
              ? 'bg-[var(--ws-accent-soft)] border-[var(--ws-accent-line)] text-[var(--ws-accent-text)]'
              : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]'
          }`}
        >
          <Palette className="w-3.5 h-3.5" />
          Tampilan &amp; Tema
        </button>
      </div>

      {modalTab === 'appearance' ? (
        <div className="p-4 sm:p-5 overflow-y-auto flex-1 min-h-0">
          <WorkspaceAppearancePanel
            activeWorkspace={activeWorkspace}
            isDark={isDark}
            reducedEffects={reducedEffects}
            onToggleReducedEffects={onToggleReducedEffects}
            onSwitchWorkspace={onSwitchWorkspace}
            onToast={onToast}
          />
        </div>
      ) : (
      <div className="p-5 space-y-5 overflow-y-auto">
        {/* Avatar Section */}
        <div className="flex items-center gap-4 p-3.5 rounded-xl border border-[var(--line)] bg-[var(--surface-2)]">
          <UserAvatar displayName={user.displayName} avatarUrl={avatarUrlForUser(user)} size="lg" />
          <div className="min-w-0 flex-1">
            <div className="text-sm font-bold text-[var(--text)] truncate">{user.displayName}</div>
            <div className="text-xs font-mono-tabular text-[var(--muted)]">
              @{user.username} · {user.role.toUpperCase()}
            </div>
            <div className="flex flex-wrap items-center gap-2 mt-2.5">
              <input
                ref={fileRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                className="hidden"
                onChange={(e) => void handleUpload(e.target.files?.[0])}
              />
              <button
                type="button"
                disabled={busyAvatar}
                onClick={() => fileRef.current?.click()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold"
              >
                <Camera className="w-3.5 h-3.5" />
                {busyAvatar ? tx('Mengunggah...', 'Uploading...') : tx('Ganti Foto', 'Change Photo')}
              </button>
              {user.hasAvatar && (
                <button
                  type="button"
                  disabled={busyAvatar}
                  onClick={() => void handleDeleteAvatar()}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] text-xs"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {tx('Hapus PP', 'Remove Photo')}
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Password Section */}
        <form onSubmit={(e) => void handlePassword(e)} className="space-y-3 pt-1">
          <div className="flex items-center gap-1.5 text-sm font-bold text-[var(--text)]">
            <KeyRound className="w-4 h-4 text-[var(--ws-accent-text)]" />
            {tx('Ganti Password', 'Change Password')}
          </div>
          <input type="text" name="username" value={user.username} autoComplete="username" readOnly className="hidden" tabIndex={-1} aria-hidden="true" />
          <div className="space-y-1">
            <label htmlFor={curPassId} className="block text-xs font-medium text-[var(--text-2)]">
              {tx('Password Saat Ini', 'Current Password')}
            </label>
            <input
              id={curPassId}
              name="current-password"
              type="password"
              autoComplete="current-password"
              required
              value={curPass}
              onChange={(e) => setCurPass(e.target.value)}
              placeholder={tx('Password saat ini', 'Current password')}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor={newPassId} className="block text-xs font-medium text-[var(--text-2)]">
              {tx('Password Baru (min. 8 karakter)', 'New Password (min. 8 characters)')}
            </label>
            <input
              id={newPassId}
              name="new-password"
              type="password"
              autoComplete="new-password"
              minLength={8}
              required
              value={newPass}
              onChange={(e) => setNewPass(e.target.value)}
              placeholder={tx('Password baru (min. 8 karakter)', 'New password (min. 8 characters)')}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor={confPassId} className="block text-xs font-medium text-[var(--text-2)]">
              {tx('Ulangi Password Baru', 'Confirm New Password')}
            </label>
            <input
              id={confPassId}
              name="confirm-new-password"
              type="password"
              autoComplete="new-password"
              minLength={8}
              required
              value={confPass}
              onChange={(e) => setConfPass(e.target.value)}
              placeholder={tx('Ulangi password baru', 'Confirm new password')}
              className="w-full h-[38px] px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs text-[var(--text)]"
            />
          </div>
          <button
            type="submit"
            disabled={busyPassword}
            className="w-full h-[38px] rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold disabled:opacity-60"
          >
            {busyPassword ? tx('Menyimpan...', 'Saving...') : tx('Simpan Password Baru', 'Save New Password')}
          </button>
        </form>
      </div>
      )}
    </NativeDialog>
  );
}
