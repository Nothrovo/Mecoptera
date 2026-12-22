import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useI18n } from '../lib/i18n';
import { BookMarked, Copy, Edit3, Plus, Search, Tag, Trash2, X } from 'lucide-react';
import { useState } from 'react';
import { EmptyState, NativeDialog, SectionCard } from '../components/ui/Primitives';
import {
  createRecommendation,
  deleteRecommendation,
  listRecommendations,
  updateRecommendation,
  type RecommendationItem,
  type RecommendationPayload,
} from '../lib/api';

const PRESET_CATEGORIES = [
  'Web / SQLi',
  'Brute Force / Auth',
  'RCE / Path Traversal',
  'Vulnerability / CVE',
  'Malware / Persistence',
  'Network / Recon',
  'Post-Incident Hunting',
  'General',
];

const SEVERITY_OPTIONS = [
  { key: 'all', label: 'Semua' },
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium' },
  { key: 'low', label: 'Low' },
];

function splitCommaList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function severityPillClass(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'critical':
      return 'border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]';
    case 'high':
      return 'border-[var(--orange-line)] bg-[var(--orange-bg)] text-[var(--orange)]';
    case 'medium':
      return 'border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)]';
    case 'low':
      return 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]';
    default:
      return 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)]';
  }
}

export function RecommendationLibraryView({
  onToast,
}: {
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void;
}) {
  const { tx } = useI18n();
  const qc = useQueryClient();
  const [searchQ, setSearchQ] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');

  const [modalOpen, setModalOpen] = useState(false);
  const [editingItem, setEditingItem] = useState<RecommendationItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<RecommendationItem | null>(null);

  const [formTitle, setFormTitle] = useState('');
  const [formCategory, setFormCategory] = useState('Web / SQLi');
  const [formContent, setFormContent] = useState('');
  const [formAlertTypes, setFormAlertTypes] = useState('');
  const [formTags, setFormTags] = useState('');
  const [formSeverityHint, setFormSeverityHint] = useState('all');

  const listQ = useQuery({
    queryKey: ['recommendations', searchQ, categoryFilter, severityFilter],
    queryFn: () => listRecommendations({ q: searchQ, category: categoryFilter, severity: severityFilter }),
  });

  const allCategories = Array.from(
    new Set([...PRESET_CATEGORIES, ...(listQ.data?.categories ?? [])]),
  ).filter(Boolean);

  const openCreateModal = () => {
    setEditingItem(null);
    setFormTitle('');
    setFormCategory(categoryFilter !== 'all' ? categoryFilter : 'Web / SQLi');
    setFormContent('');
    setFormAlertTypes('');
    setFormTags('');
    setFormSeverityHint(severityFilter !== 'all' ? severityFilter : 'all');
    setModalOpen(true);
  };

  const openEditModal = (item: RecommendationItem) => {
    setEditingItem(item);
    setFormTitle(item.title);
    setFormCategory(item.category || 'General');
    setFormContent(item.content);
    setFormAlertTypes(item.alertTypes.join(', '));
    setFormTags(item.tags.join(', '));
    setFormSeverityHint(item.severityHint || 'all');
    setModalOpen(true);
  };

  const saveMut = useMutation({
    mutationFn: (payload: RecommendationPayload) =>
      editingItem ? updateRecommendation(editingItem.id, payload) : createRecommendation(payload),
    onSuccess: () => {
      setModalOpen(false);
      setEditingItem(null);
      void qc.invalidateQueries({ queryKey: ['recommendations'] });
      onToast('success', editingItem ? 'Blok saran berhasil diperbarui' : 'Blok saran baru ditambahkan ke Library');
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : 'Gagal menyimpan blok saran'),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => deleteRecommendation(id),
    onSuccess: () => {
      setDeleteTarget(null);
      void qc.invalidateQueries({ queryKey: ['recommendations'] });
      onToast('info', 'Blok saran dihapus dari Library');
    },
    onError: (err) => onToast('error', err instanceof Error ? err.message : 'Gagal menghapus blok saran'),
  });

  const handleCopyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onToast('success', 'Teks saran disalin ke clipboard');
    } catch {
      onToast('error', 'Gagal menyalin ke clipboard');
    }
  };

  const items = listQ.data?.items ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[25px] font-bold tracking-tight text-[var(--text)] font-display">{tx('Library Saran', 'Recommendation Library')}</h1>
          <p className="text-xs text-[var(--muted)] mt-0.5">
            {tx(
              'Blok rekomendasi modular plug-and-play per tipe serangan — langsung dipasang ke Seksi 7 Approval atau disisipkan ke Revisi AI.',
              'Modular plug-and-play recommendation blocks per attack type — apply directly to Section 7 or inject into AI Revision.',
            )}
          </p>
        </div>

        <button
          type="button"
          onClick={openCreateModal}
          className="h-[38px] inline-flex items-center gap-1.5 px-4 rounded-lg bg-[var(--primary-bg)] hover:bg-[var(--primary-hover)] text-[var(--primary-ink)] text-xs font-semibold transition-colors"
        >
          <Plus className="w-4 h-4" />
          {tx('Tambah Saran', 'Add Recommendation')}
        </button>
      </div>

      <SectionCard className="p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <search className="relative flex-1 min-w-[240px]">
            <Search className="w-3.5 h-3.5 text-[var(--muted)] absolute left-3 top-2.5" />
            <input
              type="search"
              value={searchQ}
              onChange={(e) => setSearchQ(e.target.value)}
              placeholder={tx('Cari judul, isi tindakan, tag, atau tipe alert...', 'Search title, action text, tag, or alert type...')}
              aria-label={tx('Cari Library Saran', 'Search Recommendation Library')}
              className="w-full h-[36px] pl-8 pr-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
            />
          </search>

          <div className="flex flex-wrap items-center gap-1">
            {SEVERITY_OPTIONS.map((sev) => {
              const active = severityFilter === sev.key;
              return (
                <button
                  key={sev.key}
                  type="button"
                  onClick={() => setSeverityFilter(sev.key)}
                  className={`h-[32px] px-2.5 rounded-lg text-xs font-medium border transition-colors ${
                    active
                      ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                      : 'border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  {sev.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 pt-1 border-t border-[var(--line)]">
          <button
            type="button"
            onClick={() => setCategoryFilter('all')}
            className={`px-2.5 py-1 rounded-full text-[11px] font-semibold border transition-colors ${
              categoryFilter === 'all'
                ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)]'
                : 'border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
            }`}
          >
            {tx('Semua Kategori', 'All Categories')}
          </button>
          {(listQ.data?.categories ?? PRESET_CATEGORIES).map((cat) => {
            const active = categoryFilter.toLowerCase() === cat.toLowerCase();
            return (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`px-2.5 py-1 rounded-full text-[11px] font-medium border transition-colors ${
                  active
                    ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                    : 'border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] hover:bg-[var(--surface-hover)]'
                }`}
              >
                {cat}
              </button>
            );
          })}
        </div>
      </SectionCard>

      {listQ.isLoading ? (
        <div className="p-8 text-center text-xs font-mono-tabular text-[var(--muted)]">
          {tx('Memuat Library Saran...', 'Loading Recommendation Library...')}
        </div>
      ) : items.length === 0 ? (
        <SectionCard className="p-8">
          <EmptyState
            icon={<BookMarked className="w-6 h-6" />}
            title={tx('Belum ada blok saran yang cocok', 'No matching recommendation blocks')}
            description={tx(
              'Ubah kata kunci pencarian/filter atau klik Tambah Saran untuk membuat blok rekomendasi baru.',
              'Adjust your search/filters or click Add Recommendation to create a new block.',
            )}
          />
        </SectionCard>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {items.map((item) => (
            <SectionCard key={item.id} className="p-4 flex flex-col justify-between gap-3">
              <div className="space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h2 className="text-sm font-bold text-[var(--text)] leading-snug">{item.title}</h2>
                    <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                      <span className="text-[11px] px-2 py-0.5 rounded-full border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold">
                        {item.category}
                      </span>
                      {item.severityHint && item.severityHint !== 'all' && (
                        <span
                          className={`text-[11px] px-2 py-0.5 rounded-full border font-semibold uppercase ${severityPillClass(item.severityHint)}`}
                        >
                          {item.severityHint}
                        </span>
                      )}
                      <span className="text-[11px] font-mono-tabular text-[var(--muted)]">
                        Dipakai {item.usageCount}x
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => void handleCopyText(item.content)}
                      title="Salin teks saran"
                      className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => openEditModal(item)}
                      title="Edit blok saran"
                      className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[var(--text-2)]"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(item)}
                      title="Hapus blok saran"
                      className="p-1.5 rounded-lg border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)] hover:opacity-85"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                <p className="text-xs text-[var(--text-2)] leading-relaxed whitespace-pre-wrap">{item.content}</p>
              </div>

              {(item.alertTypes.length > 0 || item.tags.length > 0) && (
                <div className="pt-2.5 border-t border-[var(--line)] flex flex-wrap items-center gap-1.5 text-[11px]">
                  {item.alertTypes.map((at) => (
                    <span
                      key={`at-${at}`}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--amber-line)] bg-[var(--amber-bg)] text-[var(--amber)] font-medium"
                    >
                      {at}
                    </span>
                  ))}
                  {item.tags.map((tg) => (
                    <span
                      key={`tg-${tg}`}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--line)] bg-[var(--surface-2)] text-[var(--muted)] font-mono-tabular"
                    >
                      <Tag className="w-2.5 h-2.5 opacity-70" />
                      {tg}
                    </span>
                  ))}
                </div>
              )}
            </SectionCard>
          ))}
        </div>
      )}

      {/* Modal Tambah / Edit Saran */}
      <NativeDialog
        open={modalOpen}
        onClose={() => {
          if (!saveMut.isPending) setModalOpen(false);
        }}
        preventClose={saveMut.isPending}
        panelClassName="w-full max-w-xl rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <BookMarked className="w-4 h-4 text-[var(--ws-accent-text)] shrink-0" />
            <h2 className="text-sm font-bold text-[var(--text)] font-display">
              {editingItem ? 'Edit Blok Saran' : 'Tambah Blok Saran Baru'}
            </h2>
          </div>
          <button
            type="button"
            disabled={saveMut.isPending}
            onClick={() => setModalOpen(false)}
            aria-label="Tutup dialog"
            className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            saveMut.mutate({
              title: formTitle.trim(),
              category: formCategory.trim() || 'General',
              content: formContent.trim(),
              alertTypes: splitCommaList(formAlertTypes),
              tags: splitCommaList(formTags),
              severityHint: formSeverityHint,
            });
          }}
          className="p-5 space-y-3 text-xs"
        >
          <div className="space-y-1">
            <label htmlFor="rec-title" className="block text-[11px] font-semibold text-[var(--text-2)]">
              Judul Singkat Blok Saran
            </label>
            <input
              id="rec-title"
              required
              value={formTitle}
              onChange={(e) => setFormTitle(e.target.value)}
              placeholder="Mis. Aktifkan WAF OWASP CRS & Rate Limiting Login"
              className="w-full h-9 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <label htmlFor="rec-category" className="block text-[11px] font-semibold text-[var(--text-2)]">
                Kategori
              </label>
              <input
                id="rec-category"
                list="rec-category-presets"
                value={formCategory}
                onChange={(e) => setFormCategory(e.target.value)}
                placeholder="Web / SQLi"
                className="w-full h-9 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
              />
              <datalist id="rec-category-presets">
                {allCategories.map((c) => (
                  <option key={c} value={c} />
                ))}
              </datalist>
            </div>

            <div className="space-y-1">
              <label htmlFor="rec-sev" className="block text-[11px] font-semibold text-[var(--text-2)]">
                Hint Severity
              </label>
              <select
                id="rec-sev"
                value={formSeverityHint}
                onChange={(e) => setFormSeverityHint(e.target.value)}
                className="w-full h-9 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
              >
                {SEVERITY_OPTIONS.map((s) => (
                  <option key={s.key} value={s.key}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="rec-content" className="block text-[11px] font-semibold text-[var(--text-2)]">
              Isi Tindakan Rekomendasi (untuk Seksi 7)
            </label>
            <textarea
              id="rec-content"
              required
              rows={4}
              value={formContent}
              onChange={(e) => setFormContent(e.target.value)}
              placeholder="Awali dengan kata kerja imperatif aktif (Mis. Terapkan..., Blokir..., Audit...)..."
              className="w-full p-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs resize-y"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <label htmlFor="rec-alert-types" className="block text-[11px] font-semibold text-[var(--text-2)]">
                Tipe Alert Pemicu (pisah koma)
              </label>
              <input
                id="rec-alert-types"
                value={formAlertTypes}
                onChange={(e) => setFormAlertTypes(e.target.value)}
                placeholder="SQL Injection, Brute Force, CVE"
                className="w-full h-9 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="rec-tags" className="block text-[11px] font-semibold text-[var(--text-2)]">
                Tag Pencocokan (pisah koma)
              </label>
              <input
                id="rec-tags"
                value={formTags}
                onChange={(e) => setFormTags(e.target.value)}
                placeholder="sqli, waf, http 500, auth.log"
                className="w-full h-9 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
              />
            </div>
          </div>

          <div className="pt-3 border-t border-[var(--line)] flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={saveMut.isPending}
              onClick={() => setModalOpen(false)}
              className="h-9 px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-medium text-[var(--text-2)]"
            >
              Batal
            </button>
            <button
              type="submit"
              disabled={saveMut.isPending || !formTitle.trim() || !formContent.trim()}
              className="h-9 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold hover:opacity-90 disabled:opacity-45"
            >
              {saveMut.isPending ? 'Menyimpan...' : editingItem ? 'Simpan Perubahan' : 'Simpan ke Library'}
            </button>
          </div>
        </form>
      </NativeDialog>

      {/* Modal Konfirmasi Hapus */}
      <NativeDialog
        open={Boolean(deleteTarget)}
        onClose={() => {
          if (!deleteMut.isPending) setDeleteTarget(null);
        }}
        preventClose={deleteMut.isPending}
        panelClassName="w-full max-w-md rounded-2xl border border-[var(--rose-line)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden"
      >
        <div className="p-5 space-y-3 text-xs">
          <h3 className="text-sm font-bold text-[var(--rose)]">Hapus Blok Saran?</h3>
          <p className="text-[var(--text-2)]">
            Blok saran <strong>{deleteTarget?.title}</strong> akan dihapus permanen dari Library Saran. Laporan yang sudah memakai saran ini tidak terpengaruh.
          </p>
          <div className="pt-2 flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={deleteMut.isPending}
              onClick={() => setDeleteTarget(null)}
              className="h-8 px-3 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text-2)]"
            >
              Batal
            </button>
            <button
              type="button"
              disabled={deleteMut.isPending}
              onClick={() => deleteTarget && deleteMut.mutate(deleteTarget.id)}
              className="h-8 px-3.5 rounded-lg bg-[var(--rose)] text-white font-semibold"
            >
              {deleteMut.isPending ? 'Menghapus...' : 'Hapus'}
            </button>
          </div>
        </div>
      </NativeDialog>
    </div>
  );
}
