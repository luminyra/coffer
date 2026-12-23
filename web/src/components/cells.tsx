export { StatusPill, TitleCell, type Tone } from "@luminyra/console/cells";

// Id is an identifier in a table, whole on hover. A long one keeps both of
// its ends: those made at about the same time begin alike.
export function Id({ children }: { children: string }) {
  const short = children.length > 24 ? `${children.slice(0, 8)}…${children.slice(-8)}` : children;
  return (
    <span title={children} className="font-mono text-[13px] whitespace-nowrap">
      {short}
    </span>
  );
}
