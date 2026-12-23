import { createContext, useContext } from "react";

import type { ConsoleConfig, Me } from "@/lib/api";

// Session is the manager who signed in, at which ward and to which coffer.
export interface Session {
  config: ConsoleConfig;
  me: Me;
  signOut: () => void;
  // switchTo speaks for another organization of theirs, or, with none, for
  // themselves.
  switchTo: (organization: string) => Promise<void>;
}

export const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession must be used within a signed-in console");
  return session;
}
