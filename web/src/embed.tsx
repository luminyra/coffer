import "@/zod";
import { defineModule, SessionGate, useHost } from "@luminyra/console/embed";
import { outlivesSession } from "@luminyra/console/lib/cache";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type AnyRouter, RouterProvider } from "@tanstack/react-router";
import { type ReactNode, useEffect } from "react";

import { SessionContext, useSession } from "@/context/session";
import { Home } from "@/features/embed/home";
import { Unmanaged } from "@/features/embed/unmanaged";
import { texts } from "@/i18n";
import { connect, me, onForbidden, settled } from "@/lib/api";
import { qk } from "@/lib/query-keys";
import { actFor, settle } from "@/lib/ward";
import { product, queryClient } from "@/own";
import { makeRouter } from "@/router";

// The console as a part of another page, bridge's. App (app.tsx) is its
// counterpart where the console stands alone: here the page signed the
// operator in, and coffer is only asked who that is.

// arrive says who is signed in. The page does not say when their session
// began: one that is outside of any organization is taken to where the last
// one was, as after a sign-in of this console's own.
async function arrive() {
  const who = await me();
  return !who.organization_id && (await settle()) ? me() : who;
}

function Session({ children }: { children: ReactNode }) {
  const host = useHost()!;
  const queryClient = useQueryClient();
  const who = useQuery({ queryKey: qk.me("host"), queryFn: arrive, staleTime: Infinity });
  // A refusal may mean that they are no longer a manager.
  useEffect(() => onForbidden(() => void queryClient.invalidateQueries({ queryKey: ["me"] })), [queryClient]);

  // What was read belongs to the organization left behind. Asking anew who is
  // signed in takes the pages away until it is known.
  const switchTo = async (organization: string) => {
    await actFor(organization);
    const asked = queryClient.resetQueries({ queryKey: ["me"] });
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" && !outlivesSession(q.queryKey) });
    host.history.push(host.base);
    await asked;
  };
  return <SessionGate query={who}>{(me) => <SessionContext value={{ config: settled(), me, signOut: host.signOut, switchTo }}>{children}</SessionContext>}</SessionGate>;
}

function View({ router }: { router: AnyRouter }) {
  const session = useSession();
  const queryClient = useQueryClient();
  return session.me.manager ? <RouterProvider router={router} context={{ session, queryClient }} /> : <Unmanaged />;
}

export default defineModule({ product, texts, connect, client: queryClient, router: makeRouter, Session, View, Home });
