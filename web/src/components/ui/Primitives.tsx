import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, Info, RefreshCw, X } from 'lucide-react';
import {
  Component,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ErrorInfo,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type SyntheticEvent,
} from 'react';
import { renderSafeMarkdownHTML } from '../../lib/markdown';
import { useI18n } from '../../lib/i18n';
import { DipteraIcon, MecopteraIcon } from './BrandIcons';

export function SeverityBadge({ severity }: { severity?: string }) {
  const s = (severity || 'Medium').toLowerCase();
  let cls = 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]';
  if (s === 'critical') {
    cls = 'bg-[var(--rose-bg)] text-[var(--rose)] border-[var(--rose-line)] font-bold';
  } else if (s === 'high') {
    cls = 'bg-[var(--orange-bg)] text-[var(--orange)] border-[var(--orange-line)]';
  } else if (s === 'low') {
    cls = 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]';
  }
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-mono-tabular border ${cls}`}>
      {(severity || 'Medium').toUpperCase()}
    </span>
  );
}

export function StatusPill({ status, label, tooltip }: { status?: string; label?: string; tooltip?: string }) {
  const { tx } = useI18n();
  const s = (status || '').toLowerCase();
  let cls = 'bg-[var(--control)] text-[var(--text-2)] border-[var(--line)]';
  if (['ok', 'completed', 'approved', 'sent', 'true positive', 'healthy'].includes(s)) {
    cls = 'bg-[var(--green-bg)] text-[var(--green)] border-[var(--green-line)]';
  } else if (
    ['pending', 'waiting_approval', 'queued', 'running', 'delivering', 'sandbox_simulated', 'sandbox', 'revising', 'degraded'].includes(s)
  ) {
    cls = 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]';
  } else if (['failed', 'rejected', 'denied', 'unreachable', 'expired', 'delivery_partial_failed', 'error', 'deleted', 'critical'].includes(s)) {
    cls = 'bg-[var(--rose-bg)] text-[var(--rose)] border-[var(--rose-line)]';
  } else if (['skipped', 'expired_preserved', 'unconfigured', 'false positive', 'cancelled'].includes(s)) {
    cls = 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]';
  }
  const displayLabel = label ?? (s === 'cancelled' ? tx('Dibatalkan', 'Cancelled') : status || '-');
  const pill = (
    <span
      tabIndex={tooltip ? 0 : undefined}
      title={tooltip}
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-mono-tabular border ${cls} ${
        tooltip ? 'cursor-help focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ws-accent)]' : ''
      }`}
    >
      {displayLabel}
    </span>
  );
  if (!tooltip) return pill;
  return (
    <span className="relative inline-flex group">
      {pill}
      <span
        role="tooltip"
        className="pointer-events-none opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity duration-150 absolute right-0 top-full mt-1.5 z-40 w-64 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-solid)] px-2.5 py-2 text-[11px] font-sans font-normal leading-snug text-[var(--text)] shadow-xl text-left"
      >
        {tooltip}
      </span>
    </span>
  );
}

export function SourceEngineBadge({
  engine,
  id,
  compact = false,
}: {
  engine?: string;
  id?: string;
  compact?: boolean;
}) {
  const { tx } = useI18n();
  const norm = (engine || (id?.startsWith('run_') || id?.startsWith('apr_20') ? 'mecoptera' : 'diptera')).toLowerCase();
  const isDiptera = norm === 'diptera';
  const label = isDiptera ? tx('Diproses dari Diptera', 'Processed by Diptera') : tx('Diproses dari Mecoptera', 'Processed by Mecoptera');
  const cls = isDiptera
    ? 'bg-[var(--amber-bg)] text-[var(--amber)] border-[var(--amber-line)]'
    : 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)]';
  return (
    <span
      title={label}
      className={`inline-flex items-center gap-1.5 rounded-full font-mono-tabular border ${cls} ${
        compact ? 'px-2 py-0.5 text-[10px] font-semibold' : 'px-2.5 py-0.5 text-[11px] font-semibold'
      }`}
    >
      {isDiptera ? (
        <DipteraIcon className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} />
      ) : (
        <MecopteraIcon className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} />
      )}
      <span>{label}</span>
    </span>
  );
}

export function UserAvatar({
  displayName,
  avatarUrl,
  size = 'md',
}: {
  displayName: string;
  avatarUrl?: string;
  size?: 'sm' | 'md' | 'lg';
}) {
  const dims = size === 'lg' ? 'w-12 h-12 text-base' : size === 'sm' ? 'w-7 h-7 text-xs' : 'w-9 h-9 text-sm';
  const px = size === 'lg' ? 48 : size === 'sm' ? 28 : 36;
  const initial = (displayName || '?').trim().slice(0, 1).toUpperCase();
  if (avatarUrl) {
    return (
      <img
        src={avatarUrl}
        alt={displayName}
        width={px}
        height={px}
        loading="lazy"
        decoding="async"
        className={`${dims} rounded-full object-cover border border-[var(--line-strong)] shrink-0 bg-[var(--surface-2)]`}
      />
    );
  }
  return (
    <div
      className={`${dims} rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)] flex items-center justify-center font-bold shrink-0`}
    >
      {initial}
    </div>
  );
}

export function SectionCard({
  title,
  subtitle,
  action,
  children,
  className = '',
  bodyClassName = '',
  noPadding = false,
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  noPadding?: boolean;
}) {
  return (
    <section className={`rounded-xl glass-card flex flex-col ${className}`}>
      {(title || action) && (
        <div className="px-4 py-3 border-b border-[var(--line)] flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div>
            {title && <h2 className="text-sm font-bold text-[var(--text)] font-display">{title}</h2>}
            {subtitle && <p className="text-xs text-[var(--muted)] mt-0.5">{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      <div className={`${noPadding ? '' : 'p-4'} flex-1 ${bodyClassName}`}>{children}</div>
    </section>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className = '',
}: {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={`rounded-xl border border-dashed border-[var(--line-strong)] bg-[var(--surface-2)] py-10 px-6 text-center flex flex-col items-center gap-2 ${className}`}>
      <div className="w-10 h-10 rounded-full bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] flex items-center justify-center">
        {icon}
      </div>
      <div className="text-sm font-semibold text-[var(--text)]">{title}</div>
      <p className="text-xs text-[var(--muted)] max-w-md">{description}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

let cachedSupportsDisplayTransition: boolean | undefined;

function canTransitionDisplay(): boolean {
  if (cachedSupportsDisplayTransition !== undefined) return cachedSupportsDisplayTransition;
  if (typeof window === 'undefined' || !window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
    return false;
  }
  const probe = document.createElement('div');
  probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
  document.body.appendChild(probe);
  void getComputedStyle(probe).display;
  probe.style.display = 'none';
  cachedSupportsDisplayTransition = getComputedStyle(probe).display === 'block';
  probe.remove();
  return cachedSupportsDisplayTransition;
}

function supportsTopLayerExit(): boolean {
  if (typeof window === 'undefined') return false;
  return Boolean(window.CSS?.supports?.('overlay', 'auto') && canTransitionDisplay());
}

export interface NativeDialogProps {
  open: boolean;
  onClose: () => void;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  closedBy?: 'any' | 'closerequest' | 'none';
  preventClose?: boolean;
  variant?: 'center' | 'top' | 'drawer';
  panelClassName?: string;
  style?: CSSProperties;
  dataResizing?: boolean;
  children: ReactNode;
}

export function NativeDialog({
  open,
  onClose,
  ariaLabel,
  ariaLabelledBy,
  closedBy = 'any',
  preventClose = false,
  variant = 'center',
  panelClassName = 'w-full max-w-lg rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden',
  style,
  dataResizing = false,
  children,
}: NativeDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const pressedOutsideRef = useRef(false);
  const openRef = useRef(open);
  openRef.current = open;
  const [keepMounted, setKeepMounted] = useState(open);
  const renderChildren = open || keepMounted;

  const effectiveClosedBy = preventClose ? 'none' : closedBy;

  const waitForExitAnimations = useCallback(async (el: HTMLDialogElement) => {
    const animations = typeof el.getAnimations === 'function' ? el.getAnimations({ subtree: true }) : [];
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => window.setTimeout(r, 450)),
      ]);
    }
  }, []);

  const closeAnimated = useCallback(
    async (el: HTMLDialogElement) => {
      if (!el.open) {
        if (!openRef.current) setKeepMounted(false);
        return;
      }
      if (!supportsTopLayerExit()) {
        el.setAttribute('data-closing', '');
        await waitForExitAnimations(el);
        if (openRef.current) {
          el.removeAttribute('data-closing');
          return;
        }
        el.removeAttribute('data-closing');
        if (el.open) el.close();
        setKeepMounted(false);
        return;
      }
      el.close();
      await waitForExitAnimations(el);
      if (!openRef.current && !el.open) {
        setKeepMounted(false);
      }
    },
    [waitForExitAnimations],
  );

  useLayoutEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open) {
      el.removeAttribute('data-closing');
      setKeepMounted(true);
      if (!el.open) {
        el.showModal();
      }
    } else if (el.open) {
      void closeAnimated(el);
    } else {
      setKeepMounted(false);
    }
  }, [open, closeAnimated]);

  const isOutside = (e: ReactPointerEvent<HTMLDialogElement>, el: HTMLDialogElement) => {
    const r = el.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };

  const handleCancel = (e: SyntheticEvent<HTMLDialogElement>) => {
    const el = dialogRef.current;
    if (preventClose || effectiveClosedBy === 'none') {
      e.preventDefault();
      return;
    }
    if (el && !supportsTopLayerExit()) {
      e.preventDefault();
      void (async () => {
        el.setAttribute('data-closing', '');
        await waitForExitAnimations(el);
        if (!el.hasAttribute('data-closing')) return;
        el.removeAttribute('data-closing');
        if (el.open) el.close();
      })();
    }
  };

  const handleDialogClose = () => {
    const el = dialogRef.current;
    if (el) {
      el.removeAttribute('data-closing');
      el.returnValue = '';
    }
    if (open) {
      onClose();
    } else if (el) {
      void waitForExitAnimations(el).then(() => {
        if (!openRef.current && !el.open) setKeepMounted(false);
      });
    }
  };

  const handlePointerDown = (e: ReactPointerEvent<HTMLDialogElement>) => {
    const el = dialogRef.current;
    if (!el || effectiveClosedBy !== 'any' || preventClose) {
      pressedOutsideRef.current = false;
      return;
    }
    if (typeof HTMLDialogElement !== 'undefined' && 'closedBy' in HTMLDialogElement.prototype && supportsTopLayerExit()) {
      pressedOutsideRef.current = false;
      return;
    }
    pressedOutsideRef.current = isOutside(e, el);
  };

  const handlePointerUp = (e: ReactPointerEvent<HTMLDialogElement>) => {
    const el = dialogRef.current;
    if (!el || !pressedOutsideRef.current || effectiveClosedBy !== 'any' || preventClose) {
      pressedOutsideRef.current = false;
      return;
    }
    const outside = isOutside(e, el);
    pressedOutsideRef.current = false;
    if (outside && el.open) {
      if (!supportsTopLayerExit()) {
        void (async () => {
          el.setAttribute('data-closing', '');
          await waitForExitAnimations(el);
          if (!el.hasAttribute('data-closing')) return;
          el.removeAttribute('data-closing');
          if (el.open) el.close();
        })();
      } else {
        el.close();
      }
    }
  };

  return (
    <dialog
      ref={dialogRef}
      aria-label={ariaLabelledBy ? undefined : ariaLabel}
      aria-labelledby={ariaLabelledBy}
      onCancel={handleCancel}
      onClose={handleDialogClose}
      onPointerDown={handlePointerDown}
      onPointerUp={handlePointerUp}
      style={style}
      data-resizing={dataResizing ? 'true' : undefined}
      className={`mecoptera-dialog mecoptera-dialog--${variant} ${panelClassName}`}
      {...({ closedby: supportsTopLayerExit() ? effectiveClosedBy : 'none' } as Record<string, string>)}
    >
      {renderChildren ? children : null}
    </dialog>
  );
}

function clampDrawerWidth(width: number, minW: number, maxW: number, maxViewportRatio: number): number {
  const vwCap = typeof window !== 'undefined' ? Math.floor(window.innerWidth * maxViewportRatio) : maxW;
  const upper = Math.max(minW, Math.min(maxW, vwCap));
  return Math.max(minW, Math.min(upper, Math.round(width)));
}

export function SlideDrawer({
  open,
  onClose,
  title,
  subtitle,
  wide = false,
  size,
  resizable = false,
  minWidth = 520,
  maxWidth = 1280,
  maxViewportRatio = 0.88,
  defaultWidth,
  storageKey,
  bodyClassName = 'flex-1 overflow-y-auto p-5 space-y-4',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  wide?: boolean;
  size?: 'default' | 'wide' | 'xl' | 'full';
  resizable?: boolean;
  minWidth?: number;
  maxWidth?: number;
  maxViewportRatio?: number;
  defaultWidth?: number;
  storageKey?: string;
  bodyClassName?: string;
  children: ReactNode;
}) {
  const fallbackWidth = defaultWidth ?? (size === 'xl' ? 1024 : size === 'wide' || wide ? 768 : 576);
  const [isMobile, setIsMobile] = useState(() => (typeof window !== 'undefined' ? window.innerWidth < 640 : false));
  const [drawerWidth, setDrawerWidth] = useState<number>(() => {
    if (!resizable || typeof window === 'undefined') return fallbackWidth;
    try {
      if (storageKey) {
        const saved = Number(window.localStorage.getItem(storageKey));
        if (Number.isFinite(saved) && saved > 0) {
          return clampDrawerWidth(saved, minWidth, maxWidth, maxViewportRatio);
        }
      }
    } catch {
      // Ignore storage access failures
    }
    return clampDrawerWidth(fallbackWidth, minWidth, maxWidth, maxViewportRatio);
  });
  const [isResizing, setIsResizing] = useState(false);

  const persistWidth = useCallback(
    (w: number) => {
      if (!storageKey || typeof window === 'undefined') return;
      try {
        window.localStorage.setItem(storageKey, String(w));
      } catch {
        // Ignore storage write errors
      }
    },
    [storageKey],
  );

  useEffect(() => {
    if (!resizable || typeof window === 'undefined') return;
    const onResize = () => {
      setIsMobile(window.innerWidth < 640);
      setDrawerWidth((cur) => clampDrawerWidth(cur, minWidth, maxWidth, maxViewportRatio));
    };
    onResize();
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, [resizable, minWidth, maxWidth, maxViewportRatio]);

  const startResize = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!resizable || isMobile || typeof window === 'undefined') return;
    e.preventDefault();
    e.stopPropagation();
    const target = e.currentTarget;
    target.setPointerCapture?.(e.pointerId);
    setIsResizing(true);

    let latest = drawerWidth;
    const onMove = (ev: PointerEvent) => {
      latest = clampDrawerWidth(window.innerWidth - ev.clientX, minWidth, maxWidth, maxViewportRatio);
      setDrawerWidth(latest);
    };
    const onFinish = () => {
      setIsResizing(false);
      persistWidth(latest);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onFinish);
      window.removeEventListener('pointercancel', onFinish);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onFinish);
    window.addEventListener('pointercancel', onFinish);
  };

  const resetWidth = () => {
    const clamped = clampDrawerWidth(fallbackWidth, minWidth, maxWidth, maxViewportRatio);
    setDrawerWidth(clamped);
    persistWidth(clamped);
  };

  const onHandleKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (!resizable) return;
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = clampDrawerWidth(drawerWidth + 24, minWidth, maxWidth, maxViewportRatio);
      setDrawerWidth(next);
      persistWidth(next);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      const next = clampDrawerWidth(drawerWidth - 24, minWidth, maxWidth, maxViewportRatio);
      setDrawerWidth(next);
      persistWidth(next);
    } else if (e.key === 'Home') {
      e.preventDefault();
      resetWidth();
    }
  };

  const widthCls =
    resizable && !isMobile
      ? 'max-w-none'
      : size === 'full'
        ? 'max-w-[calc(100vw-48px)] md:max-w-[calc(100vw-228px)] lg:max-w-[calc(100vw-240px)]'
        : size === 'xl'
          ? 'max-w-5xl'
          : size === 'wide' || wide
            ? 'max-w-3xl'
            : 'max-w-xl';

  const effectiveMaxWidthPx =
    typeof window !== 'undefined' ? Math.max(minWidth, Math.min(maxWidth, Math.floor(window.innerWidth * maxViewportRatio))) : maxWidth;

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      ariaLabel={title}
      variant="drawer"
      dataResizing={isResizing}
      style={resizable && !isMobile ? { width: `${drawerWidth}px`, maxWidth: `${effectiveMaxWidthPx}px` } : undefined}
      panelClassName={`h-full w-full ${widthCls} bg-[var(--surface-solid)] border-l border-[var(--line)] shadow-2xl ${isResizing ? 'select-none' : ''}`}
    >
      {resizable && !isMobile && (
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="Ubah lebar panel (drag ke kiri/kanan, double-click untuk reset)"
          aria-valuemin={minWidth}
          aria-valuemax={effectiveMaxWidthPx}
          aria-valuenow={drawerWidth}
          tabIndex={0}
          title="Geser tepi untuk memperlebar/memperkecil panel (double-click untuk reset)"
          onPointerDown={startResize}
          onDoubleClick={resetWidth}
          onKeyDown={onHandleKeyDown}
          className="hidden sm:flex group absolute inset-y-0 left-0 z-30 w-2.5 cursor-col-resize items-center justify-center touch-none focus-visible:outline-none"
        >
          <span
            className={`w-1 h-12 rounded-full transition-colors duration-150 ${
              isResizing
                ? 'bg-[var(--ws-accent)] shadow-[0_0_10px_var(--ws-accent)]'
                : 'bg-[var(--line-strong)]/60 group-hover:bg-[var(--ws-accent)] group-focus-visible:bg-[var(--ws-accent)]'
            }`}
          />
        </div>
      )}
      <div className="px-5 py-3.5 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-start justify-between gap-3 shrink-0">
        <div className="min-w-0">
          <h3 className="text-sm font-bold text-[var(--text)] font-display">{title}</h3>
          {subtitle && <p className="text-xs font-mono-tabular text-[var(--muted)] mt-0.5">{subtitle}</p>}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Tutup panel"
          className="p-2 rounded-lg border border-[var(--line)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] shrink-0"
        >
          <X className="w-4 h-4" />
        </button>
      </div>
      <div className={bodyClassName}>{children}</div>
    </NativeDialog>
  );
}

export interface ToastItem {
  id: string;
  tone: 'success' | 'error' | 'info';
  title?: string;
  text: string;
  actionLabel?: string;
  onAction?: () => void;
}

export function ToastStack({
  toasts,
  onDismiss,
  embedded = false,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
  embedded?: boolean;
}) {
  const wrapperCls = embedded
    ? 'space-y-2 w-full'
    : 'fixed bottom-4 right-4 z-50 space-y-2 max-w-sm w-full pointer-events-none';
  const assertiveToasts = toasts.filter((t) => t.tone === 'error');
  const politeToasts = toasts.filter((t) => t.tone !== 'error');

  const renderToast = (t: ToastItem) => {
    const cls =
      t.tone === 'success'
        ? 'bg-[var(--surface-solid)] text-[var(--text)] border-[var(--green-line)] shadow-[0_12px_32px_rgba(16,185,129,0.14)]'
        : t.tone === 'error'
          ? 'bg-[var(--surface-solid)] text-[var(--text)] border-[var(--rose-line)] shadow-[0_12px_32px_rgba(244,63,94,0.16)]'
          : 'bg-[var(--surface-solid)] text-[var(--text)] border-[var(--ws-accent-line)] shadow-[0_12px_32px_rgba(14,165,233,0.14)]';
    const iconTone =
      t.tone === 'success'
        ? 'text-[var(--green)]'
        : t.tone === 'error'
          ? 'text-[var(--rose)]'
          : 'text-[var(--ws-accent-text)]';
    const Icon = t.tone === 'success' ? CheckCircle2 : t.tone === 'error' ? AlertTriangle : Info;
    return (
      <div
        key={t.id}
        className={`mecoptera-toast-in pointer-events-auto rounded-xl border px-3.5 py-3 flex items-center justify-between gap-3 text-xs ${cls}`}
      >
        <div className="flex items-start gap-2.5 min-w-0 flex-1">
          {!t.title && <Icon className={`w-4 h-4 shrink-0 mt-0.5 ${iconTone}`} />}
          <div className="min-w-0 space-y-0.5">
            {t.title && (
              <div className="flex items-center gap-1.5 font-bold text-[13px] text-[var(--text)] leading-snug">
                <Icon className={`w-3.5 h-3.5 shrink-0 ${iconTone}`} />
                <span className="truncate">{t.title}</span>
              </div>
            )}
            <div className="text-xs text-[var(--text-2)] leading-relaxed break-words">{t.text}</div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {t.actionLabel && t.onAction && (
            <button
              type="button"
              onClick={() => {
                t.onAction?.();
                onDismiss(t.id);
              }}
              className="px-2.5 py-1.5 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] hover:opacity-90 text-xs font-semibold text-[var(--ws-accent-text)] whitespace-nowrap cursor-pointer"
            >
              {t.actionLabel}
            </button>
          )}
          <button
            type="button"
            onClick={() => onDismiss(t.id)}
            aria-label="Tutup notifikasi"
            className="p-1 rounded-md text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className={wrapperCls}>
      <div role="alert" aria-live="assertive" aria-atomic="true" className={assertiveToasts.length > 0 ? 'space-y-2' : undefined}>
        {assertiveToasts.map(renderToast)}
      </div>
      <div role="status" aria-live="polite" aria-atomic="true" className={politeToasts.length > 0 ? 'space-y-2' : undefined}>
        {politeToasts.map(renderToast)}
      </div>
    </div>
  );
}

export class ErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean; message: string }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error.message || 'Terjadi kesalahan render halaman' };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error captured cleanly by boundary UI
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="rounded-xl border border-[var(--rose-line)] bg-[var(--rose-bg)] p-6 text-center space-y-3 my-6">
          <div className="text-sm font-bold text-[var(--rose)]">Halaman mengalami gangguan render</div>
          <div className="text-xs font-mono-tabular text-[var(--text-2)]">{this.state.message}</div>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="h-[36px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Muat Ulang Halaman
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function PaginationBar({
  total,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 25, 50, 100],
  compact = false,
}: {
  total: number;
  page: number;
  pageSize: number;
  onPageChange: (nextPage: number) => void;
  onPageSizeChange: (nextSize: number) => void;
  pageSizeOptions?: number[];
  compact?: boolean;
}) {
  const { tx } = useI18n();
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const start = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const end = Math.min(total, safePage * pageSize);

  const pageNumbers = (() => {
    if (totalPages <= 5 || compact) {
      const maxWin = compact ? 3 : 5;
      let s = Math.max(1, safePage - Math.floor(maxWin / 2));
      const e = Math.min(totalPages, s + maxWin - 1);
      s = Math.max(1, e - maxWin + 1);
      const arr: Array<number | 'ellipsis'> = [];
      for (let i = s; i <= e; i++) arr.push(i);
      return arr;
    }
    const arr: Array<number | 'ellipsis'> = [1];
    if (safePage > 3) arr.push('ellipsis');
    const midStart = Math.max(2, safePage - 1);
    const midEnd = Math.min(totalPages - 1, safePage + 1);
    for (let i = midStart; i <= midEnd; i++) arr.push(i);
    if (safePage < totalPages - 2) arr.push('ellipsis');
    if (totalPages > 1) arr.push(totalPages);
    return arr;
  })();

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-2 border-t border-[var(--line)] bg-[var(--surface-2)] text-xs ${
        compact ? 'px-3 py-2.5' : 'px-4 py-3'
      }`}
    >
      <div className="flex items-center gap-2 font-mono-tabular text-[var(--muted)]">
        <span>
          {compact ? `${start}–${end} / ${total}` : tx(`Menampilkan ${start}–${end} dari ${total} case`, `Showing ${start}–${end} of ${total} cases`)}
        </span>
        <select
          aria-label={tx('Jumlah item per halaman', 'Items per page')}
          value={pageSize}
          onChange={(e) => onPageSizeChange(Number(e.target.value))}
          className="h-[30px] px-2 rounded-md border border-[var(--line-strong)] bg-[var(--surface)] text-xs text-[var(--text)] font-mono-tabular"
        >
          {pageSizeOptions.map((n) => (
            <option key={n} value={n}>
              {n} / {tx('hal', 'page')}
            </option>
          ))}
        </select>
      </div>

      <div className="inline-flex items-center gap-1 font-mono-tabular">
        <button
          type="button"
          disabled={safePage <= 1}
          onClick={() => onPageChange(safePage - 1)}
          aria-label={tx('Halaman sebelumnya', 'Previous page')}
          className="h-[30px] px-2 inline-flex items-center justify-center rounded-md border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] disabled:opacity-40"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
        </button>

        {pageNumbers.map((item, idx) =>
          item === 'ellipsis' ? (
            <span key={`e-${idx}`} className="px-1.5 text-[var(--muted)]">
              ...
            </span>
          ) : (
            <button
              key={item}
              type="button"
              onClick={() => onPageChange(item)}
              aria-current={item === safePage ? 'page' : undefined}
              className={`h-[30px] min-w-[30px] px-2 inline-flex items-center justify-center rounded-md border text-xs font-semibold transition-colors ${
                item === safePage
                  ? 'bg-[var(--primary-bg)] text-[var(--primary-ink)] border-[var(--primary-bg)]'
                  : 'border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]'
              }`}
            >
              {item}
            </button>
          ),
        )}

        <button
          type="button"
          disabled={safePage >= totalPages}
          onClick={() => onPageChange(safePage + 1)}
          aria-label={tx('Halaman berikutnya', 'Next page')}
          className="h-[30px] px-2 inline-flex items-center justify-center rounded-md border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)] disabled:opacity-40"
        >
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}

const SAFE_MD_ELEMENTS = [
  'h1',
  'h2',
  'h3',
  'p',
  'hr',
  'pre',
  'code',
  'strong',
  'em',
  'ul',
  'ol',
  'li',
  'div',
  'table',
  'thead',
  'tbody',
  'tr',
  'th',
  'td',
];
const SAFE_MD_ATTRIBUTES = ['class', 'start'];

export function SafeMarkdown({ markdown, className = '' }: { markdown: string; className?: string }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const html = useMemo(() => renderSafeMarkdownHTML(markdown), [markdown]);

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const maybeSanitized = el as HTMLDivElement & {
      setHTML?: (input: string, opts?: { sanitizer?: { elements?: string[]; attributes?: string[] } }) => void;
    };
    if (typeof maybeSanitized.setHTML === 'function') {
      maybeSanitized.setHTML(html, {
        sanitizer: {
          elements: SAFE_MD_ELEMENTS,
          attributes: SAFE_MD_ATTRIBUTES,
        },
      });
    } else {
      el.innerHTML = html;
    }
  }, [html]);

  return <div ref={hostRef} className={className} />;
}
