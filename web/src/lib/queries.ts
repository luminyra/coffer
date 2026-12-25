import type { Cursor } from "@luminyra/console/data-table/data-table";
import { infiniteQueryOptions, queryOptions, useInfiniteQuery } from "@tanstack/react-query";

import { api, type AuditEvent, type Credential, enc, type Grant, type Invocation, type Page, type Provider, type Query } from "@/lib/api";
import { qk } from "@/lib/query-keys";
import { organizations } from "@/lib/ward";

// How many rows a page of a table has, which is one page of the API.
export const pageSize = 25;

// Machines ask at any time: what waits for a decision is read again this
// often while the page is in view.
const often = 15_000;

// coffer's lists come in pages, each with the cursor of the next. The audit
// calls its entries events.
function pages<T>(key: readonly unknown[], path: string, query?: Query, refetchInterval?: number) {
  return infiniteQueryOptions({
    queryKey: key,
    queryFn: async ({ pageParam }) => {
      const r = await api.get<{ items?: T[]; events?: T[]; next?: string }>(path, { ...query, limit: pageSize, cursor: pageParam });
      return { items: r.items ?? r.events ?? [], next: r.next ?? "" };
    },
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
    refetchInterval,
    // What is read again by itself is also read again as its page opens.
    ...(refetchInterval && { staleTime: 0 }),
  });
}

// usePages reads such a list as a table's cursor.
export function usePages<T>(options: ReturnType<typeof pages<T>>): { cursor: Cursor<T>; error: Error | null; loading: boolean } {
  const q = useInfiniteQuery(options);
  return {
    cursor: { pages: q.data?.pages.map((p) => p.items) ?? [], hasMore: q.hasNextPage, loading: q.isFetching, load: () => q.fetchNextPage() },
    error: q.error,
    loading: q.isPending,
  };
}

// The most that a page of the API holds, for what the forms offer to pick.
export const most = 200;

export const organizationsQuery = queryOptions({ queryKey: qk.organizations(), queryFn: organizations, staleTime: 60_000 });
export const providersQuery = queryOptions({ queryKey: qk.providers(), queryFn: () => api.get<Provider[]>("/v1/providers"), staleTime: 300_000 });

export const approvalsQuery = pages<Invocation>(qk.approvals(), "/v1/approvals", undefined, often);
export const invocationsQuery = (filter: Record<string, string | undefined>) => pages<Invocation>(qk.invocations(filter), "/v1/invocations", filter);
export const unreviewedQuery = queryOptions({ queryKey: qk.unreviewed(), queryFn: () => api.get<Page<Invocation>>("/v1/invocations", { state: "unknown", reviewed: "false", limit: 5 }), refetchInterval: 60_000 });

// The newest calls that failed, for a glance at the last few days.
export const failedQuery = queryOptions({ queryKey: qk.failed(), queryFn: () => api.get<Page<Invocation>>("/v1/invocations", { state: "failed", limit: pageSize }), refetchInterval: 60_000 });

// An invocation that may still change is read again while it is in view.
export const invocationQuery = (id: string) =>
  queryOptions({
    queryKey: qk.invocation(id),
    queryFn: () => api.get<Invocation>(`/v1/invocations/${enc(id)}`),
    refetchInterval: (q) => (["waiting", "approved", "pending"].includes(q.state.data?.state ?? "") ? often : false),
  });

export const credentialsQuery = pages<Credential>(qk.credentials(), "/v1/credentials");
export const allCredentialsQuery = queryOptions({ queryKey: qk.allCredentials(), queryFn: () => api.get<Page<Credential>>("/v1/credentials", { limit: most }).then((p) => p.items) });
export const credentialQuery = (id: string) => queryOptions({ queryKey: qk.credential(id), queryFn: () => api.get<Credential>(`/v1/credentials/${enc(id)}`) });

export const grantsQuery = (filter: Record<string, string | undefined>) => pages<Grant>(qk.grants(filter), "/v1/grants", filter);
export const allGrantsQuery = queryOptions({ queryKey: qk.allGrants(), queryFn: () => api.get<Page<Grant>>("/v1/grants", { limit: most }).then((p) => p.items), staleTime: 60_000 });

export const auditQuery = (filter: Record<string, string | undefined>) => pages<AuditEvent>(qk.audit(filter), "/v1/audit", filter);
