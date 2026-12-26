import type { RouterPlace } from "@luminyra/console/embed";
import { record, scrolls, withRecords } from "@luminyra/console/records";
import { NotFound } from "@luminyra/console/not-found";
import type { QueryClient } from "@tanstack/react-query";
import { type AnyRouter, createRootRouteWithContext, createRoute, createRouter, lazyRouteComponent } from "@tanstack/react-router";
import { z } from "zod";

import { AuthenticatedLayout } from "@/components/layout/authenticated-layout";
import type { Session } from "@/context/session";

interface RouterContext {
  session: Session;
  queryClient: QueryClient;
}

// Routes live in the URL's hash, so any static host serves one file for
// every page and a reload never reaches the API's paths. Each page is its
// own chunk, loaded when the page is first opened.
const root = createRootRouteWithContext<RouterContext>()({ component: AuthenticatedLayout, notFoundComponent: NotFound });
const getParentRoute = () => root;

// The filters of a list are in its address. One that makes no sense, as in
// a link typed by hand, is left out.
const text = z.coerce.string().optional().catch(undefined);
const day = z.iso.date().optional().catch(undefined);

// The first page is a list too. Nothing can be under the path / itself.
const approvals = createRoute({ getParentRoute, id: "approvals", component: withRecords(lazyRouteComponent(() => import("@/features/approvals"), "Approvals")) });

const credentials = createRoute({ getParentRoute, path: "/credentials", component: withRecords(lazyRouteComponent(() => import("@/features/credentials"), "Credentials")) });

const invocations = createRoute({
  getParentRoute,
  path: "/invocations",
  validateSearch: z.object({ actor: text, action: text, state: text, credential: text }),
  component: withRecords(lazyRouteComponent(() => import("@/features/invocations"), "Invocations")),
});

const routeTree = root.addChildren([
  approvals.addChildren([
    createRoute({ getParentRoute: () => approvals, path: "/" }),
    createRoute({ getParentRoute: () => approvals, path: "approvals/$invocation", ...record(lazyRouteComponent(() => import("@/features/invocations/invocation-detail"), "ApprovalPage")) }),
  ]),
  credentials.addChildren([
    createRoute({ getParentRoute: () => credentials, path: "$credential", ...record(lazyRouteComponent(() => import("@/features/credentials/credential-detail"), "CredentialDetail")) }),
  ]),
  createRoute({ getParentRoute, path: "/grants", validateSearch: z.object({ subject: text, credential: text }), component: lazyRouteComponent(() => import("@/features/grants"), "Grants") }),
  invocations.addChildren([
    createRoute({ getParentRoute: () => invocations, path: "$invocation", ...record(lazyRouteComponent(() => import("@/features/invocations/invocation-detail"), "InvocationPage")) }),
  ]),
  createRoute({
    getParentRoute,
    path: "/audit",
    validateSearch: z.object({ action: text, outcome: text, actor: text, resource: text, from: day, to: day }),
    component: lazyRouteComponent(() => import("@/features/audit"), "Audit"),
  }),
]);

// makeRouter makes the router of these pages, for a history and the part of the
// address before them.
export const makeRouter = (at: RouterPlace) => {
  const router = createRouter({
    routeTree,
    ...at,
    // Whoever renders the router passes the session and query client.
    context: { session: undefined!, queryClient: undefined! },
    defaultPreload: "intent",
    scrollRestoration: scrolls((): AnyRouter => router),
  });
  return router;
};

export type Router = ReturnType<typeof makeRouter>;

declare module "@tanstack/react-router" {
  interface Register {
    router: Router;
  }
}
