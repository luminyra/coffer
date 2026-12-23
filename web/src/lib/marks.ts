// What a text holds that a reader may not see. Coffer points such characters
// out, by position and code, but only the first hundred of a text. The
// console looks for them by itself, too, so that none goes unmarked.

export interface Mark {
  at: number;
  code: string;
}

export interface Hidden {
  count: number;
  marks: Mark[];
}

// A Piece is a run of a text that shows, or one character that does not:
// then code names it.
export interface Piece {
  text: string;
  code?: string;
}

// unseen are the characters that show as nothing, or as a space other than
// the usual one, or not as what they are: controls, formatting, unusual
// spaces and line ends, variation selectors, fillers, private use, unassigned
// and halves of a character.
const unseen = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{Co}\p{Cn}\p{Cs}\p{Variation_Selector}\p{Default_Ignorable_Code_Point}\u2800\ufffc\ufffd]|\u2d7f|\u{16fe4}|\u{1d159}/u;

// combining are the marks that stand on the character before them. After
// maxStacked in a row the rest are named rather than drawn: a pile of them
// runs into the lines above and below. Coffer has the same rule in
// internal/action/text.go, and both are tested with its hidden.json.
const combining = /\p{M}/u;
const maxStacked = 3;

// backwards are the letters of scripts that are written from right to left,
// by their blocks. Digits and punctuation beside them change places on the
// screen.
const backwards = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;

// turns reports whether a text may be shown in another order than it has.
export const turns = (text: string) => backwards.test(text);

function usual(char: string): boolean {
  return char === " " || char === "\n" || char === "\t";
}

const codeOf = (char: string) => `U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`;

// pieces cuts a text at the characters that a reader may not see, or that may
// cover others: those
// that coffer names, whose positions count Unicode characters, and any that
// the console finds. A line feed after a carriage return ends a line and
// takes the return with it.
export function pieces(text: string, hidden?: Hidden): Piece[] {
  const named = new Map(hidden?.marks.map((m) => [m.at, m.code]));
  const out: Piece[] = [];
  let run = "";
  const chars = Array.from(text);
  let stacked = 0;
  chars.forEach((char, i) => {
    if (char === "\r" && chars[i + 1] === "\n" && !named.has(i)) return;
    const odd = !usual(char) && unseen.test(char);
    if (combining.test(char)) stacked++;
    else if (!odd) stacked = 0;
    const code = named.get(i) ?? (odd || (stacked > maxStacked && combining.test(char)) ? codeOf(char) : undefined);
    if (!code) {
      run += char;
      return;
    }
    if (run) out.push({ text: run });
    run = "";
    out.push({ text: char, code });
  });
  if (run) out.push({ text: run });
  return out;
}

// lines cuts a text into its lines, each in pieces.
export function lines(text: string, hidden?: Hidden): Piece[][] {
  const out: Piece[][] = [[]];
  for (const piece of pieces(text, hidden)) {
    if (piece.code) {
      out.at(-1)!.push(piece);
      continue;
    }
    piece.text.split("\n").forEach((part, i) => {
      if (i > 0) out.push([]);
      if (part) out.at(-1)!.push({ text: part });
    });
  }
  return out;
}

// hiddenIn counts the characters of a text that a reader may not see: what
// coffer counted, or what the console found when that is more.
export function hiddenIn(text: string, hidden?: Hidden): number {
  return Math.max(hidden?.count ?? 0, pieces(text, hidden).filter((p) => p.code).length);
}

// length counts the characters of a text as coffer does.
export const length = (text: string) => Array.from(text).length;
