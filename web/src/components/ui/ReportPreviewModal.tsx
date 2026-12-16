import { Download, ExternalLink, FileText, X } from 'lucide-react';
import { NativeDialog } from './Primitives';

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
  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      ariaLabel={`Pratinjau PDF — ${title}`}
      panelClassName="w-full max-w-5xl h-[90dvh] rounded-2xl border border-[var(--line-strong)] bg-[var(--surface)] shadow-2xl flex flex-col overflow-hidden"
    >
      <div className="px-4 py-3 border-b border-[var(--line)] bg-[var(--surface-2)] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <FileText className="w-4 h-4 text-[var(--ws-accent-text)] shrink-0" />
          <h3 className="text-sm font-bold text-[var(--text)] font-display truncate">{title}</h3>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href={pdfUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] text-xs font-semibold text-[var(--text-2)]"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            Buka Tab Baru
          </a>
          <a
            href={`${pdfUrl}?download=1`}
            download
            className="h-[34px] inline-flex items-center gap-1.5 px-3 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold"
          >
            <Download className="w-3.5 h-3.5" />
            Unduh PDF
          </a>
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

      <iframe
        src={pdfUrl}
        title={`Pratinjau PDF — ${title}`}
        className="w-full flex-1 border-0 bg-slate-100"
      />
    </NativeDialog>
  );
}
