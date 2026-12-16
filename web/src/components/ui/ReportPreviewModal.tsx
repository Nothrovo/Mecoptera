import { AlertTriangle, Download, ExternalLink, FileText, RefreshCw, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { NativeDialog } from './Primitives';

function parseFilenameFromDisposition(header: string | null, fallbackTitle: string): string {
  if (header) {
    const match = /filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i.exec(header);
    if (match?.[1]) {
      try {
        return decodeURIComponent(match[1].trim());
      } catch {
        return match[1].trim();
      }
    }
  }
  const clean = fallbackTitle
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
  return `${clean || 'mecoptera-report'}.pdf`;
}

export function ReportPreviewModal({
  open,
  onClose,
  title,
  pdfUrl,
  docxUrl,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  pdfUrl: string;
  docxUrl: string;
}) {
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [downloadName, setDownloadName] = useState<string>('mecoptera-report.pdf');
  const [loading, setLoading] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  useEffect(() => {
    if (!open || !pdfUrl) {
      setBlobUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return null;
      });
      setLoading(false);
      setErrorMsg(null);
      setElapsedSec(0);
      return;
    }

    const controller = new AbortController();
    let revokedUrl: string | null = null;
    const startedAt = Date.now();
    setLoading(true);
    setErrorMsg(null);
    setElapsedSec(0);
    setBlobUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return null;
    });

    const timer = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - startedAt) / 1000));
    }, 500);

    void (async () => {
      try {
        const resp = await fetch(pdfUrl, {
          credentials: 'include',
          signal: controller.signal,
        });
        if (!resp.ok) {
          let detail = `HTTP ${resp.status}`;
          const ct = resp.headers.get('content-type') || '';
          if (ct.includes('application/json')) {
            const body = (await resp.json().catch(() => null)) as { error?: string; message?: string } | null;
            detail = body?.error || body?.message || detail;
          } else {
            const text = await resp.text().catch(() => '');
            if (text.trim()) detail = text.trim().slice(0, 260);
          }
          throw new Error(detail);
        }

        const blob = await resp.blob();
        if (controller.signal.aborted) return;
        const pdfBlob = blob.type === 'application/pdf' ? blob : new Blob([blob], { type: 'application/pdf' });
        const objectUrl = URL.createObjectURL(pdfBlob);
        revokedUrl = objectUrl;
        setDownloadName(parseFilenameFromDisposition(resp.headers.get('content-disposition'), title));
        setBlobUrl(objectUrl);
      } catch (err) {
        if (controller.signal.aborted) return;
        setErrorMsg(err instanceof Error ? err.message : 'Gagal memuat pratinjau PDF');
      } finally {
        window.clearInterval(timer);
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    })();

    return () => {
      controller.abort();
      window.clearInterval(timer);
      if (revokedUrl) {
        URL.revokeObjectURL(revokedUrl);
      }
    };
  }, [open, pdfUrl, title, reloadNonce]);

  const loadingPct = Math.min(92, Math.round(12 + 80 * (1 - Math.exp(-elapsedSec / 10))));

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      ariaLabel={`Pratinjau PDF — ${title}`}
      panelClassName="w-full max-w-5xl h-[90dvh] rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl flex flex-col overflow-hidden"
    >
      <div className="px-4 py-3 border-b border-[var(--line)] bg-[var(--surface-2)] flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <FileText className="w-4 h-4 text-[var(--ws-accent-text)] shrink-0" />
          <h3 className="text-sm font-bold text-[var(--text)] font-display truncate">{title}</h3>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {blobUrl ? (
            <a
              href={blobUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)]"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Buka Tab Baru
            </a>
          ) : (
            <button
              type="button"
              disabled
              className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-semibold text-[var(--muted)] opacity-55 cursor-not-allowed"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Buka Tab Baru
            </button>
          )}
          {blobUrl ? (
            <a
              href={blobUrl}
              download={downloadName}
              className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold"
            >
              <Download className="w-3.5 h-3.5" />
              Unduh PDF
            </a>
          ) : (
            <button
              type="button"
              disabled
              className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold opacity-60 cursor-not-allowed"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              {loading ? 'Menyiapkan PDF...' : 'Unduh PDF'}
            </button>
          )}
          <a
            href={docxUrl}
            download
            className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-xs font-semibold"
          >
            <Download className="w-3.5 h-3.5" />
            Unduh DOCX
          </a>
          <button
            type="button"
            onClick={onClose}
            aria-label="Tutup pratinjau"
            className="h-[34px] w-[34px] inline-flex items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {loading ? (
        <div className="flex-1 flex flex-col items-center justify-center p-8 bg-[var(--bg)]/60 text-center">
          <div className="w-full max-w-md rounded-xl border border-[var(--line-strong)] bg-[var(--surface-solid)] p-5 shadow-lg space-y-3">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="inline-flex items-center gap-2 font-semibold text-[var(--text)]">
                <RefreshCw className="w-4 h-4 animate-spin text-[var(--ws-accent-text)] shrink-0" />
                Mengonversi laporan ke PDF via Gotenberg...
              </span>
              <span className="font-mono-tabular font-bold text-[var(--ws-accent-text)]">{loadingPct}%</span>
            </div>
            <div
              role="progressbar"
              aria-label="Progress konversi PDF"
              aria-valuenow={loadingPct}
              aria-valuemin={0}
              aria-valuemax={100}
              className="h-2 w-full rounded-full bg-[var(--surface-2)] overflow-hidden border border-[var(--line)]"
            >
              <div
                style={{ width: `${loadingPct}%` }}
                className="h-full rounded-full bg-[var(--ws-accent)] transition-[width] duration-500 ease-out"
              />
            </div>
            <p className="text-[11px] font-mono-tabular text-[var(--muted)]">
              Durasi: {elapsedSec} dtk · Laporan dengan banyak IP/halaman dapat memakan waktu 10–45 detik.
            </p>
          </div>
        </div>
      ) : errorMsg ? (
        <div className="flex-1 flex flex-col items-center justify-center p-8 bg-[var(--bg)]/60">
          <div className="w-full max-w-lg rounded-xl border border-[var(--rose-line)] bg-[var(--surface-solid)] p-5 shadow-lg space-y-3">
            <div className="flex items-start gap-2.5 text-xs text-[var(--rose)]">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="space-y-1 min-w-0">
                <div className="font-bold">Gagal membuat pratinjau PDF</div>
                <div className="font-mono-tabular break-words text-[var(--text-2)]">{errorMsg}</div>
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setReloadNonce((n) => n + 1)}
                className="h-[34px] inline-flex items-center gap-1.5 px-3.5 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Coba Lagi
              </button>
            </div>
          </div>
        </div>
      ) : blobUrl ? (
        <iframe
          src={blobUrl}
          title={`Pratinjau PDF — ${title}`}
          className="w-full flex-1 border-0 bg-slate-100"
        />
      ) : null}
    </NativeDialog>
  );
}
