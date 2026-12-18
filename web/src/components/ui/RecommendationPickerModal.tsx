import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowDown,
  ArrowUp,
  BookmarkPlus,
  BookMarked,
  Check,
  Plus,
  Search,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import {
  createRecommendation,
  markRecommendationsUsed,
  suggestRecommendations,
  type RecommendationItem,
} from '../../lib/api';
import { parseSection7Recommendations, replaceSection7Recommendations } from '../../lib/recommendations';
import { NativeDialog } from './Primitives';

interface StackBlock {
  localId: string;
  libId?: string;
  title?: string;
  text: string;
  savedToLib?: boolean;
}

export interface RecommendationPickerModalProps {
  open: boolean;
  onClose: () => void;
  mode: 'apply' | 'select';
  approvalId?: string;
  caseName?: string;
  severity?: string;
  markdown?: string;
  busy?: boolean;
  initialSelectedIds?: string[];
  onApplyMarkdown?: (nextMarkdown: string, usedIds: string[]) => Promise<void> | void;
  onConfirmSelection?: (items: RecommendationItem[]) => void;
  onToast?: (type: 'success' | 'error' | 'info', msg: string) => void;
}

function makeLocalId(): string {
  return `blk_${Math.random().toString(36).slice(2, 9)}`;
}

export function RecommendationPickerModal({
  open,
  onClose,
  mode,
  approvalId,
  caseName,
  severity,
  markdown = '',
  busy = false,
  initialSelectedIds = [],
  onApplyMarkdown,
  onConfirmSelection,
  onToast,
}: RecommendationPickerModalProps) {
  const qc = useQueryClient();
  const [leftTab, setLeftTab] = useState<'suggested' | 'all'>('suggested');
  const [searchQ, setSearchQ] = useState('');
  const [catFilter, setCatFilter] = useState('all');

  // State for mode="apply"
  const [stack, setStack] = useState<StackBlock[]>([]);
  const [savingBlockId, setSavingBlockId] = useState<string | null>(null);

  // State for mode="select"
  const [selectedMap, setSelectedMap] = useState<Record<string, RecommendationItem>>({});

  const suggestQ = useQuery({
    queryKey: ['recommendations', 'suggest', approvalId ?? '', caseName ?? '', severity ?? ''],
    queryFn: () =>
      suggestRecommendations({
        approvalId,
        caseName,
        severity,
        markdown: approvalId ? undefined : markdown,
      }),
    enabled: open,
    staleTime: 20_000,
  });

  const suggested = suggestQ.data?.suggested ?? [];
  const allItems = suggestQ.data?.all ?? [];
  const categories = suggestQ.data?.categories ?? [];

  useEffect(() => {
    if (!open) return;
    setSearchQ('');
    setCatFilter('all');
    if (mode === 'apply') {
      const existing = parseSection7Recommendations(markdown);
      setStack(
        existing.map((txt) => ({
          localId: makeLocalId(),
          text: txt,
        })),
      );
    } else if (mode === 'select') {
      const next: Record<string, RecommendationItem> = {};
      for (const it of allItems) {
        if (initialSelectedIds.includes(it.id)) {
          next[it.id] = it;
        }
      }
      setSelectedMap(next);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, mode, approvalId]);

  useEffect(() => {
    if (!open || mode !== 'select' || allItems.length === 0) return;
    setSelectedMap((prev) => {
      const next = { ...prev };
      let changed = false;
      for (const id of initialSelectedIds) {
        if (!next[id]) {
          const found = allItems.find((x) => x.id === id);
          if (found) {
            next[id] = found;
            changed = true;
          }
        }
      }
      return changed ? next : prev;
    });
  }, [open, mode, allItems, initialSelectedIds]);

  const effectiveTab = leftTab === 'suggested' && suggested.length === 0 && !suggestQ.isLoading ? 'all' : leftTab;

  const filteredSource = useMemo(() => {
    const base = effectiveTab === 'suggested' ? suggested : allItems;
    const q = searchQ.trim().toLowerCase();
    return base.filter((it) => {
      if (catFilter !== 'all' && it.category.toLowerCase() !== catFilter.toLowerCase()) return false;
      if (!q) return true;
      return (
        it.title.toLowerCase().includes(q) ||
        it.content.toLowerCase().includes(q) ||
        it.tags.some((t) => t.toLowerCase().includes(q)) ||
        it.alertTypes.some((a) => a.toLowerCase().includes(q))
      );
    });
  }, [effectiveTab, suggested, allItems, searchQ, catFilter]);

  const addBlockFromLib = (item: RecommendationItem) => {
    setStack((prev) => {
      const dup = prev.some((b) => b.libId === item.id || b.text.trim() === item.content.trim());
      if (dup) {
        onToast?.('info', `"${item.title}" sudah ada di rakitan Seksi 7`);
        return prev;
      }
      return [...prev, { localId: makeLocalId(), libId: item.id, title: item.title, text: item.content }];
    });
  };

  const toggleSelectItem = (item: RecommendationItem) => {
    setSelectedMap((prev) => {
      const next = { ...prev };
      if (next[item.id]) delete next[item.id];
      else next[item.id] = item;
      return next;
    });
  };

  const moveBlock = (index: number, dir: -1 | 1) => {
    setStack((prev) => {
      const target = index + dir;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      const [item] = next.splice(index, 1);
      next.splice(target, 0, item);
      return next;
    });
  };

  const saveBlockMut = useMutation({
    mutationFn: async (blk: StackBlock) => {
      const clean = blk.text.trim();
      const firstSentence = clean.split(/[.;\n]/)[0]?.trim() || 'Blok Saran Baru';
      const title = firstSentence.length > 64 ? `${firstSentence.slice(0, 61)}...` : firstSentence;
      return createRecommendation({
        title,
        category: 'General',
        content: clean,
        tags: [],
        alertTypes: [],
        severityHint: (severity || 'all').toLowerCase(),
      });
    },
    onSuccess: (res, blk) => {
      setSavingBlockId(null);
      setStack((prev) =>
        prev.map((b) => (b.localId === blk.localId ? { ...b, libId: res.item.id, title: res.item.title, savedToLib: true } : b)),
      );
      void qc.invalidateQueries({ queryKey: ['recommendations'] });
      onToast?.('success', 'Saran disimpan ke Library Saran');
    },
    onError: (err) => {
      setSavingBlockId(null);
      onToast?.('error', err instanceof Error ? err.message : 'Gagal menyimpan saran');
    },
  });

  const handleApply = async () => {
    const cleanTexts = stack.map((b) => b.text.trim()).filter(Boolean);
    if (cleanTexts.length === 0 || !onApplyMarkdown) return;
    const nextMD = replaceSection7Recommendations(markdown, cleanTexts);
    const usedIds = Array.from(new Set(stack.map((b) => b.libId).filter((x): x is string => Boolean(x))));
    await onApplyMarkdown(nextMD, usedIds);
    if (usedIds.length > 0) {
      void markRecommendationsUsed(usedIds).then(() => qc.invalidateQueries({ queryKey: ['recommendations'] }));
    }
  };

  const selectedItems = Object.values(selectedMap);

  return (
    <NativeDialog
      open={open}
      onClose={() => {
        if (!busy) onClose();
      }}
      preventClose={busy}
      closedBy={busy ? 'none' : 'any'}
      panelClassName={`w-full ${mode === 'apply' ? 'max-w-5xl' : 'max-w-3xl'} rounded-2xl border border-[var(--line-strong)] bg-[var(--surface-solid)] backdrop-blur-2xl shadow-2xl overflow-hidden`}
    >
      <div className="px-5 py-3.5 border-b border-[var(--line)] bg-[var(--surface-2)] flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <BookMarked className="w-5 h-5 text-[var(--ws-accent-text)] shrink-0 mt-0.5" />
          <div className="min-w-0">
            <h2 className="text-base font-bold text-[var(--text)] font-display">
              {mode === 'apply' ? 'Rakit Seksi 7 — Library Saran Plug & Play' : 'Pilih Saran dari Library untuk Revisi AI'}
            </h2>
            {caseName && <p className="text-xs text-[var(--text-2)] truncate mt-0.5">{caseName}</p>}
          </div>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={onClose}
          aria-label="Tutup Library Saran"
          className="p-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] disabled:opacity-50"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div
        className={`p-4 grid gap-4 max-h-[72dvh] overflow-y-auto overscroll-contain ${
          mode === 'apply' ? 'grid-cols-1 lg:grid-cols-12' : 'grid-cols-1'
        }`}
      >
        {/* Left / Main Source Picker */}
        <div className={`${mode === 'apply' ? 'lg:col-span-6' : ''} space-y-2.5 min-w-0`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-0.5">
              <button
                type="button"
                onClick={() => setLeftTab('suggested')}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-semibold transition-colors ${
                  effectiveTab === 'suggested'
                    ? 'bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)]'
                    : 'text-[var(--text-2)] hover:text-[var(--text)] border border-transparent'
                }`}
              >
                <Sparkles className="w-3 h-3" />
                Disarankan ({suggested.length})
              </button>
              <button
                type="button"
                onClick={() => setLeftTab('all')}
                className={`px-2.5 py-1 rounded-md text-xs font-semibold transition-colors ${
                  effectiveTab === 'all'
                    ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border border-[var(--ws-accent-line)]'
                    : 'text-[var(--text-2)] hover:text-[var(--text)] border border-transparent'
                }`}
              >
                Semua ({allItems.length})
              </button>
            </div>

            <search className="relative flex-1 min-w-[180px]">
              <Search className="w-3.5 h-3.5 text-[var(--muted)] absolute left-2.5 top-2.5" />
              <input
                type="search"
                value={searchQ}
                onChange={(e) => setSearchQ(e.target.value)}
                placeholder="Filter saran..."
                className="w-full h-8 pl-8 pr-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] text-xs"
              />
            </search>
          </div>

          {categories.length > 0 && (
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setCatFilter('all')}
                className={`px-2 py-0.5 rounded-full text-[11px] border ${
                  catFilter === 'all'
                    ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                    : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)]'
                }`}
              >
                Semua
              </button>
              {categories.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCatFilter(cat)}
                  className={`px-2 py-0.5 rounded-full text-[11px] border ${
                    catFilter === cat
                      ? 'border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold'
                      : 'border-[var(--line)] bg-[var(--surface-2)] text-[var(--text-2)]'
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>
          )}

          <div className="space-y-2 max-h-[48dvh] overflow-y-auto pr-1 overscroll-contain">
            {suggestQ.isLoading ? (
              <div className="py-8 text-center text-xs text-[var(--muted)] font-mono-tabular">
                Menganalisis kesesuaian saran untuk case ini...
              </div>
            ) : filteredSource.length === 0 ? (
              <div className="py-6 text-center text-xs text-[var(--muted)] border border-dashed border-[var(--line)] rounded-xl">
                Tidak ada blok saran yang cocok dengan filter ini.
              </div>
            ) : (
              filteredSource.map((item) => {
                const isSelected = Boolean(selectedMap[item.id]);
                const alreadyInStack = stack.some((b) => b.libId === item.id || b.text.trim() === item.content.trim());
                return (
                  <div
                    key={item.id}
                    className={`rounded-xl border p-3 space-y-1.5 transition-colors ${
                      mode === 'select' && isSelected
                        ? 'border-[var(--amber-line)] bg-[var(--amber-bg)]'
                        : 'border-[var(--line)] bg-[var(--surface-2)] hover:border-[var(--line-strong)]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-bold text-[var(--text)] leading-snug">{item.title}</div>
                        <div className="flex flex-wrap items-center gap-1.5 mt-1">
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] font-semibold">
                            {item.category}
                          </span>
                          {(item.matchReasons ?? []).slice(0, 3).map((mr) => (
                            <span
                              key={mr}
                              className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--amber-bg)] text-[var(--amber)] border border-[var(--amber-line)] font-medium"
                            >
                              {mr}
                            </span>
                          ))}
                        </div>
                      </div>

                      {mode === 'apply' ? (
                        <button
                          type="button"
                          onClick={() => addBlockFromLib(item)}
                          disabled={alreadyInStack}
                          className={`h-7 px-2.5 rounded-lg text-[11px] font-semibold inline-flex items-center gap-1 shrink-0 ${
                            alreadyInStack
                              ? 'border border-[var(--green-line)] bg-[var(--green-bg)] text-[var(--green)]'
                              : 'bg-[var(--primary-bg)] text-[var(--primary-ink)] hover:opacity-90'
                          }`}
                        >
                          {alreadyInStack ? <Check className="w-3 h-3" /> : <Plus className="w-3 h-3" />}
                          {alreadyInStack ? 'Terpasang' : 'Pasang'}
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => toggleSelectItem(item)}
                          className={`h-7 px-2.5 rounded-lg text-[11px] font-semibold inline-flex items-center gap-1 shrink-0 ${
                            isSelected
                              ? 'bg-[var(--amber)] text-slate-950'
                              : 'border border-[var(--line-strong)] bg-[var(--surface)] text-[var(--text-2)]'
                          }`}
                        >
                          {isSelected ? <Check className="w-3 h-3" /> : <Plus className="w-3 h-3" />}
                          {isSelected ? 'Dipilih' : 'Pilih'}
                        </button>
                      )}
                    </div>
                    <p className="text-[11px] text-[var(--text-2)] leading-relaxed">{item.content}</p>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right Stack Builder (mode === 'apply') */}
        {mode === 'apply' && (
          <div className="lg:col-span-6 space-y-2.5 min-w-0 lg:border-l lg:border-[var(--line)] lg:pl-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-[var(--text)]">Rakitan Seksi 7 Laporan ({stack.length} butir)</div>
                <div className="text-[11px] text-[var(--muted)]">
                  Urutkan, edit langsung agar sesuai artefak host/IP, atau simpan saran bagus ke Library.
                </div>
              </div>
              <button
                type="button"
                onClick={() =>
                  setStack((prev) => [...prev, { localId: makeLocalId(), text: '' }])
                }
                className="h-7 px-2.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface-2)] hover:bg-[var(--surface-hover)] text-[11px] font-semibold inline-flex items-center gap-1 shrink-0"
              >
                <Plus className="w-3 h-3" />
                Baris Kustom
              </button>
            </div>

            <div className="space-y-2 max-h-[48dvh] overflow-y-auto pr-1 overscroll-contain">
              {stack.length === 0 ? (
                <div className="py-8 text-center text-xs text-[var(--muted)] border border-dashed border-[var(--line)] rounded-xl">
                  Klik <strong>+ Pasang</strong> di panel kiri atau <strong>+ Baris Kustom</strong> untuk menyusun Seksi 7.
                </div>
              ) : (
                stack.map((blk, idx) => (
                  <div key={blk.localId} className="rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-2.5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-bold font-mono-tabular text-[var(--ws-accent-text)]">
                        #{idx + 1} {blk.title ? `· ${blk.title}` : '· Butir Laporan'}
                      </span>
                      <div className="flex items-center gap-1">
                        {!blk.libId && !blk.savedToLib && blk.text.trim().length > 10 && (
                          <button
                            type="button"
                            disabled={savingBlockId === blk.localId}
                            onClick={() => {
                              setSavingBlockId(blk.localId);
                              saveBlockMut.mutate(blk);
                            }}
                            title="Simpan saran ini ke Library Saran untuk dipakai lagi nanti"
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-[var(--ws-accent-line)] bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] text-[10px] font-semibold"
                          >
                            <BookmarkPlus className="w-3 h-3" />
                            Simpan ke Library
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={idx === 0}
                          onClick={() => moveBlock(idx, -1)}
                          aria-label="Naikkan urutan"
                          className="p-1 rounded border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] disabled:opacity-35"
                        >
                          <ArrowUp className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          disabled={idx === stack.length - 1}
                          onClick={() => moveBlock(idx, 1)}
                          aria-label="Turunkan urutan"
                          className="p-1 rounded border border-[var(--line)] bg-[var(--surface)] text-[var(--text-2)] disabled:opacity-35"
                        >
                          <ArrowDown className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setStack((prev) => prev.filter((b) => b.localId !== blk.localId))}
                          aria-label="Hapus butir"
                          className="p-1 rounded border border-[var(--rose-line)] bg-[var(--rose-bg)] text-[var(--rose)]"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    </div>
                    <textarea
                      rows={2}
                      value={blk.text}
                      onChange={(e) => {
                        const val = e.target.value;
                        setStack((prev) => prev.map((b) => (b.localId === blk.localId ? { ...b, text: val } : b)));
                      }}
                      placeholder="Tulis tindakan rekomendasi imperatif aktif..."
                      className="w-full p-2 rounded-lg border border-[var(--line)] bg-[var(--surface)] text-xs resize-y"
                    />
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>

      <div className="px-5 py-3.5 border-t border-[var(--line)] bg-[var(--surface-2)] flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] text-[var(--muted)]">
          {mode === 'apply'
            ? 'Mengubah Seksi 7 saja tanpa menyentuh seksi lain — otomatis sinkron ke DFIR-IRIS & Google Doc.'
            : `${selectedItems.length} blok saran dipilih untuk disisipkan ke instruksi Revisi AI.`}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="h-9 px-3.5 rounded-lg border border-[var(--line-strong)] bg-[var(--surface)] text-xs font-medium text-[var(--text-2)]"
          >
            Batal
          </button>
          {mode === 'apply' ? (
            <button
              type="button"
              disabled={busy || stack.every((b) => !b.text.trim())}
              onClick={() => void handleApply()}
              className="h-9 px-4 rounded-lg bg-[var(--primary-bg)] text-[var(--primary-ink)] text-xs font-semibold hover:opacity-90 disabled:opacity-45"
            >
              {busy ? 'Menyimpan & Sinkron...' : `Terapkan ke Seksi 7 & Sinkron`}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                onConfirmSelection?.(selectedItems);
                onClose();
              }}
              className="h-9 px-4 rounded-lg bg-[var(--amber)] text-slate-950 text-xs font-semibold hover:opacity-90"
            >
              Pasang ({selectedItems.length}) ke Revisi AI
            </button>
          )}
        </div>
      </div>
    </NativeDialog>
  );
}
