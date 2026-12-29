const two = (n: number): string => String(n).padStart(2, '0');

/** A moment to come, in the reader's own time zone: the day, and with less
 *  than two days to go also the time of day and how long that is from now. */
export function momentWords(unixSeconds: number, nowMs: number = Date.now()): string {
  const at = new Date(unixSeconds * 1000);
  const day = `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())}`;
  const left = unixSeconds - nowMs / 1000;
  if (left >= 2 * 86400) return day;
  const clock = `${day} ${two(at.getHours())}:${two(at.getMinutes())}`;
  if (left < 60) return clock;
  return `${clock} (in ${left < 7200 ? `${Math.floor(left / 60)} min` : `${Math.floor(left / 3600)} hours`})`;
}
