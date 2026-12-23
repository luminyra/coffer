import { useMemo } from "react";
import { useTranslation } from "react-i18next";

import { type Hidden, lines, type Piece, pieces } from "@/lib/marks";

// Pieces writes what a machine sent, as text and nothing else: no Markdown,
// no link. A character that a reader may not see is not written but named in
// its place, so that it can neither hide nor turn around what follows it.
function Pieces({ of }: { of: Piece[] }) {
  const { t } = useTranslation();
  return of.map((p, i) =>
    p.code ? (
      <mark key={i} data-hidden title={t("text.hiddenCharacter")} className="mx-px rounded border border-warning/40 bg-waiting-wash px-1 font-mono text-[0.85em] font-medium whitespace-nowrap text-warning">
        {p.code}
      </mark>
    ) : (
      <span key={i}>{p.text}</span>
    ),
  );
}

// PlainText shows a text whole, line by line with their numbers. Spaces keep
// their width and wrap, and a long line wraps rather than run out of view.
export function PlainText({ text, hidden, label }: { text: string; hidden?: Hidden; label: string }) {
  const all = useMemo(() => lines(text, hidden), [text, hidden]);
  const width = `${String(all.length).length + 1}ch`;
  return (
    <div role="group" aria-label={label} dir="ltr" className="overflow-hidden rounded-lg border bg-background py-2 font-mono text-[13px] leading-6">
      {all.map((line, i) => (
        <div key={i} className="flex gap-3 px-3">
          {all.length > 1 && (
            <span aria-hidden="true" className="shrink-0 text-right text-muted-foreground select-none" style={{ width }}>
              {i + 1}
            </span>
          )}
          <span className="min-w-0 flex-1 [overflow-wrap:anywhere] whitespace-break-spaces">
            <Pieces of={line} />
          </span>
        </div>
      ))}
    </div>
  );
}

// Name is what a machine calls itself, on one line of text. Whoever runs the
// machine may have chosen it; only its ID tells it apart.
export function Name({ children, hidden }: { children: string; hidden?: Hidden }) {
  const all = useMemo(() => pieces(children, hidden), [children, hidden]);
  return (
    <bdi className="[overflow-wrap:anywhere]">
      <Pieces of={all} />
    </bdi>
  );
}
