import type { LinkProps } from "@tanstack/react-router";
import { FileCheck2, History, KeyRound, type LucideIcon, ScrollText, ShieldCheck } from "lucide-react";

export interface NavItem {
  to: NonNullable<LinkProps["to"]>;
  label: "approvals" | "credentials" | "grants" | "invocations" | "audit";
  icon: LucideIcon;
  // of is where the pages of its items are, when that is not under to.
  of?: string;
}

// nav lists the console's pages. All of them are for managers alone.
export const nav: { items: NavItem[] }[] = [
  {
    items: [
      { to: "/", label: "approvals", icon: FileCheck2, of: "/approvals" },
      { to: "/credentials", label: "credentials", icon: KeyRound },
      { to: "/grants", label: "grants", icon: ShieldCheck },
      { to: "/invocations", label: "invocations", icon: History },
      { to: "/audit", label: "audit", icon: ScrollText },
    ],
  },
];

// within says whether the page at pathname is that of item, or under it.
export function within(pathname: string, { to, of = to }: NavItem): boolean {
  return pathname === to || pathname.startsWith(`${of}/`);
}
