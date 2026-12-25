import { Booting, Leaving } from "@luminyra/console/booting";
import { ErrorAlert } from "@luminyra/console/error-alert";
import { outlivesSession } from "@luminyra/console/lib/cache";
import { callback } from "@luminyra/console/lib/ward";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createHashHistory, RouterProvider } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { type Session, SessionContext } from "@/context/session";
import { Login } from "@/features/auth/login";
import { NoAccess } from "@/features/auth/no-access";
import { ApiError, config as loadConfig, me as whoami, onForbidden } from "@/lib/api";
import { qk } from "@/lib/query-keys";
import { actFor, settle, ward } from "@/lib/ward";
import { makeRouter } from "@/router";

const router = makeRouter({ history: createHashHistory() });

// expire ends a session that coffer no longer accepts; App sets it while
// someone is signed in.
let expire: (() => void) | null = null;

// expireSession signs out locally after a request was refused with 401.
// It does nothing while no one is signed in.
export function expireSession() {
  const end = expire;
  expire = null;
  end?.();
}

// The query ward sent the browser back with, read once as the page loads.
const returned = callback();

// App reads config.json, finishes a sign-in at ward, asks coffer who that
// is, and shows the console to a manager of credentials: coffer decides at
// each call. Whoever is not signed in goes to ward's login page at once; a
// page of the console's own shows only when that did not work, or would go
// round in circles.
export function App() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const config = useQuery({ queryKey: qk.config(), queryFn: loadConfig, staleTime: Infinity, retry: false });
  const [session, setSession] = useState(() => (!returned && ward.signedIn() ? "kept" : ""));
  const back = useQuery({
    queryKey: qk.wardCallback(),
    queryFn: async () => {
      ward.forget();
      await ward.finish(returned!);
      await settle();
      return true;
    },
    enabled: !!returned,
    staleTime: Infinity,
    gcTime: Infinity,
    retry: false,
  });
  useEffect(() => {
    if (back.data) setSession("new");
  }, [back.data]);
  const me = useQuery({
    queryKey: qk.me(session),
    queryFn: whoami,
    enabled: config.isSuccess && session !== "",
    staleTime: Infinity,
    retry: false,
  });
  const login = useMutation({ mutationKey: ["me", "ward"], gcTime: 0, meta: { inline: true }, mutationFn: () => ward.signIn(config.data!) });

  // halted keeps the console from going to ward by itself.
  const [halted, setHalted] = useState(false);
  const forget = () => {
    ward.forget();
    queryClient.removeQueries({ predicate: (q) => !outlivesSession(q.queryKey) });
    setSession("");
  };
  const ready = me.data !== undefined;
  useEffect(() => {
    if (!ready) return;
    expire = () => {
      // A session that ends right after ward gave it would end again.
      if (returned && performance.now() < 60_000) setHalted(true);
      forget();
    };
    return () => {
      expire = null;
    };
  }, [ready, queryClient]);

  // Asking again who is signed in may end the session, too, and a refusal
  // may mean that they are no longer a manager.
  const over = ready && me.error instanceof ApiError && me.error.status === 401;
  useEffect(() => {
    if (over) expireSession();
  }, [over]);
  useEffect(() => onForbidden(() => void queryClient.invalidateQueries({ queryKey: ["me"] })), [queryClient]);

  // What was read belongs to the organization left behind.
  const switchTo = async (organization: string) => {
    await actFor(organization);
    setSession(`${organization} ${Date.now()}`);
    queryClient.removeQueries({ predicate: (q) => !outlivesSession(q.queryKey) });
    // Not awaited: it ends only where the router is on the page.
    void router.navigate({ to: "/" });
  };

  // Signing out goes through ward, or its sign-on would let the browser
  // straight back in.
  const signOut = async () => {
    const elsewhere = await ward.signOutURL();
    ward.forget();
    if (elsewhere) window.location.assign(elsewhere);
    else {
      setHalted(true);
      forget();
    }
  };

  // A session kept from before that coffer refuses now has run out.
  const ranOut = session === "kept" && me.error instanceof ApiError && me.error.status === 401;
  const failure = login.error ?? (ranOut ? null : me.error) ?? back.error;
  const leaving = config.isSuccess && !halted && !failure && !back.isLoading && (ranOut || (session === "" && !ward.signedIn()));
  const gone = useRef(false);
  const { mutate: leave } = login;
  useEffect(() => {
    if (!leaving || gone.current) return;
    gone.current = true;
    leave();
  }, [leaving, leave]);

  if (config.isPending || back.isLoading || (back.isSuccess && session === "" && ward.signedIn())) return <Booting />;
  if (config.isError) return <ErrorAlert error={config.error} className="mx-auto mt-24 max-w-md" />;
  if (leaving) return <Leaving />;
  if (session === "" || (me.isError && !me.data)) {
    return (
      <Login
        host={new URL(config.data.issuer).host}
        pending={login.isPending || login.isSuccess}
        error={!failure ? undefined : failure === back.error ? t("login.failed", { reason: failure.message }) : failure.message}
        onSignIn={() => login.mutate()}
      />
    );
  }
  if (!me.data) return <Booting />;
  if (!me.data.manager) return <NoAccess me={me.data} onSwitch={switchTo} onSignOut={() => void signOut()} />;
  const value: Session = { config: config.data, me: me.data, signOut: () => void signOut(), switchTo };
  return (
    <SessionContext value={value}>
      <RouterProvider router={router} context={{ session: value, queryClient }} />
    </SessionContext>
  );
}
