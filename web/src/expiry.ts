const DAY = 864e5;

// The site limit until /api/rules has answered (the server's own default).
export const DEFAULT_MAX_DAYS = 30;

// dayStr is the local "YYYY-MM-DD" that <input type="date"> wants, for a time in ms.
export const dayStr = (ms: number) => {
  const d = new Date(ms);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 10);
};

// daysFromNow is the local day n days ahead.
export const daysFromNow = (n: number) => dayStr(Date.now() + n * DAY);

// endOfDay is the end of the chosen local day as an ISO time, kept between now+1h and just under the server's
// cap of maxDays (the last allowed day would overshoot it). "" for an unusable date: the server rejects it.
export function endOfDay(day: string, maxDays: number): string {
  const ms = new Date(`${day}T23:59:59`).getTime();
  if (isNaN(ms)) return "";
  return new Date(Math.max(Math.min(ms, Date.now() + maxDays * DAY - 6e4), Date.now() + 36e5)).toISOString();
}
