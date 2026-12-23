import type { Credential } from "@/lib/api";
import { soon } from "@/lib/days";

// A credential is said to expire this many days ahead.
export const notice = 14;

// stateOf is a word for whether a credential can be used, and for how long.
export function stateOf(c: Credential): "disabled" | "expired" | "expiring" | "active" {
  if (!c.active) return "disabled";
  if (soon(c.expires_at, 0)) return "expired";
  return soon(c.expires_at, notice) ? "expiring" : "active";
}
