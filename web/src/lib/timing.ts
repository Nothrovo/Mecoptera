export function formatDurationCompact(ms: number | null | undefined, lang: 'id' | 'en' = 'id'): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '';
  const clamped = Math.max(0, Math.round(ms));
  if (clamped < 1000) return lang === 'en' ? '< 1s' : '< 1d';

  const totalSec = Math.floor(clamped / 1000);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;

  const uDay = lang === 'en' ? 'd' : 'hr';
  const uHour = lang === 'en' ? 'h' : 'j';
  const uMin = 'm';
  const uSec = lang === 'en' ? 's' : 'd';

  if (days > 0) {
    return hours > 0 ? `${days}${uDay} ${hours}${uHour}` : `${days}${uDay}`;
  }
  if (hours > 0) {
    return minutes > 0 ? `${hours}${uHour} ${minutes}${uMin}` : `${hours}${uHour}`;
  }
  if (minutes > 0) {
    return seconds > 0 ? `${minutes}${uMin} ${seconds}${uSec}` : `${minutes}${uMin}`;
  }
  return `${seconds}${uSec}`;
}

export function formatTimestampWIB(iso?: string | null, locale = 'id-ID'): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return (
    d.toLocaleString(locale, {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      timeZone: 'Asia/Jakarta',
    }) + ' WIB'
  );
}
