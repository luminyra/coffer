type Filter = Record<string, string | number | undefined>;

// qk names every query the console caches; each key starts with its own
// first segment and holds one shape of data.
export const qk = {
  config: () => ["config"] as const,
  wardCallback: () => ["ward-callback"] as const,
  me: (session: string) => ["me", session] as const,
  organizations: () => ["organizations"] as const,
  providers: () => ["providers"] as const,
  approvals: () => ["approvals"] as const,
  invocations: (filter: Filter) => ["invocations", filter] as const,
  unreviewed: () => ["unreviewed"] as const,
  failed: () => ["failed"] as const,
  invocation: (id: string) => ["invocation", id] as const,
  credentials: () => ["credentials"] as const,
  allCredentials: () => ["all-credentials"] as const,
  credential: (id: string) => ["credential", id] as const,
  grants: (filter: Filter) => ["grants", filter] as const,
  allGrants: () => ["all-grants"] as const,
  audit: (filter: Filter) => ["audit", filter] as const,
};
