// Days, as YYYY-MM-DD, of the calendar of whoever is signed in.

const day = 86_400_000;

function at(text: string | undefined, plus: number): Date | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text ?? "");
  if (!m) return undefined;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + plus);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

// span is the moments, in RFC 3339, between which the days from and to lie,
// both included, in the browser's time zone. An empty day is no bound.
export function span(from: string | undefined, to: string | undefined): { since?: string; until?: string } {
  return { since: at(from, 0)?.toISOString(), until: at(to, 1)?.toISOString() };
}

// ahead is the day that is so many days from now.
export function ahead(days: number, now = new Date()): string {
  const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() + days);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

// endOf is the end of a day, or the moment that is at most so many days
// from now when that comes first; undefined for no day.
export function endOf(text: string | undefined, most?: number, now = Date.now()): string | undefined {
  const end = at(text, 1)?.getTime();
  if (end === undefined) return undefined;
  // A minute short of the limit, as clocks differ.
  return new Date(most === undefined ? end : Math.min(end, now + most * day - 60_000)).toISOString();
}

// recent are those of a list that are no older than so many days.
export function recent<T extends { created_at: string }>(list: T[], days: number, now = Date.now()): T[] {
  return list.filter((x) => Date.parse(x.created_at) >= now - days * day);
}

// soon says whether a moment is past, or less than so many days away.
export function soon(moment: string | undefined, days: number, now = Date.now()): boolean {
  return !!moment && Date.parse(moment) < now + days * day;
}
