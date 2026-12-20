import { useSyncExternalStore } from 'react';
import type { SSEConsoleLogEvent } from './sse';

const MAX_LIVE_CONSOLE_ENTRIES = 100;

let entries: SSEConsoleLogEvent[] = [];
const listeners = new Set<() => void>();

function notify() {
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): SSEConsoleLogEvent[] {
  return entries;
}

export function pushLiveConsoleEntry(entry: SSEConsoleLogEvent): void {
  entries = [entry, ...entries].slice(0, MAX_LIVE_CONSOLE_ENTRIES);
  notify();
}

export function clearLiveConsoleEntries(): void {
  if (entries.length === 0) return;
  entries = [];
  notify();
}

export function useLiveConsoleEntries(): SSEConsoleLogEvent[] {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
