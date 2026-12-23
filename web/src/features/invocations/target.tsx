import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";

import type { Invocation, ScopeValue } from "@/lib/api";
import { allGrantsQuery } from "@/lib/queries";

// scopeText is a value that a grant allows, by the name it had then.
export const scopeText = (v: ScopeValue) => v.label || v.value;

// targetOf is what an invocation is about, as far as a line tells it: the
// repository, and the issue or pull request in it.
function targetOf(v: Invocation, names: Map<string, string>): string {
  const { repository, number } = v.params ?? {};
  const known = v.approval?.scope?.repository;
  const place = known ? scopeText(known) : repository === undefined ? "" : (names.get(String(repository)) ?? String(repository));
  return number === undefined ? place : `${place} #${String(number)}`;
}

// useTarget is targetOf, which knows the names that repositories had in the
// grants.
export function useTarget(): (v: Invocation) => string {
  const grants = useQuery(allGrantsQuery).data;
  const names = useMemo(() => new Map((grants ?? []).flatMap((g) => (g.constraints.repository ?? []).flatMap((v) => (v.label ? [[v.value, v.label] as const] : [])))), [grants]);
  return useCallback((v) => targetOf(v, names), [names]);
}
