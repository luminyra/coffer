import type { RouterPlace } from "@luminyra/console/embed";
import { NotFound } from "@luminyra/console/not-found";
import type { QueryClient } from "@tanstack/react-query";
import { createRootRouteWithContext, createRoute, createRouter, lazyRouteComponent } from "@tanstack/react-router";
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

const routeTree = root.addChildren([
  createRoute({ getParentRoute, path: "/", component: lazyRouteComponent(() => import("@/features/approvals"), "Approvals") }),
  createRoute({ getParentRoute, path: "/approvals/$invocation", component: lazyRouteComponent(() => import("@/features/invocations/invocation-detail"), "ApprovalPage") }),
  createRoute({ getParentRoute, path: "/credentials", component: lazyRouteComponent(() => import("@/features/credentials"), "Credentials") }),
  createRoute({ getParentRoute, path: "/credentials/$credential", component: lazyRouteComponent(() => import("@/features/credentials/credential-detail"), "CredentialDetail") }),
  createRoute({ getParentRoute, path: "/grants", validateSearch: z.object({ subject: text, credential: text }), component: lazyRouteComponent(() => import("@/features/grants"), "Grants") }),
  createRoute({
    getParentRoute,
    path: "/invocations",
    validateSearch: z.object({ actor: text, action: text, state: text, credential: text }),
    component: lazyRouteComponent(() => import("@/features/invocations"), "Invocations"),
  }),
  createRoute({ getParentRoute, path: "/invocations/$invocation", component: lazyRouteComponent(() => import("@/features/invocations/invocation-detail"), "InvocationPage") }),
  createRoute({
    getParentRoute,
    path: "/audit",
    validateSearch: z.object({ action: text, outcome: text, actor: text, resource: text, from: day, to: day }),
    component: lazyRouteComponent(() => import("@/features/audit"), "Audit"),
  }),
]);

// makeRouter makes the router of these pages, for a history and the part of the
// address before them.
export const makeRouter = (at: RouterPlace) => createRouter({
  routeTree,
  ...at,
  // Whoever renders the router passes the session and query client.
  context: { session: undefined!, queryClient: undefined! },
  defaultPreload: "intent",
  scrollRestoration: true,
});

export type Router = ReturnType<typeof makeRouter>;

declare module "@tanstack/react-router" {
  interface Register {
    router: Router;
  }
}
