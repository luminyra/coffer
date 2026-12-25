import { TitleCell as Cell } from "@luminyra/console/cells";
import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

export { StatusPill, type Tone } from "@luminyra/console/cells";

// TitleCell is a row's name with a line under it. Both wrap, so that a long
// one neither widens the table nor is cut off.
export function TitleCell({ icon, title, sub }: { icon?: LucideIcon; title: ReactNode; sub?: ReactNode }) {
  const wraps = "whitespace-normal [overflow-wrap:anywhere]";
  return <Cell icon={icon} title={<span className={wraps}>{title}</span>} sub={sub && <span className={wraps}>{sub}</span>} />;
}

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

// narrowHidden leaves a column out of a table that has no room for it, as
// beside the sidebar on a window of 1024 pixels. What it says is on the
// row's page, or in another of its cells as narrowOnly. A phone lists every
// column.
export const narrowHidden = "@max-[70rem]/table:hidden";
export const narrowOnly = "hidden @max-[70rem]/table:block";

// pinned keeps the column of a row's actions in sight at the right edge
// while the rest of a wide table scrolls under it.
export const pinned = "sticky right-0 bg-card [thead_&]:bg-background [tr:hover>&]:bg-background";
