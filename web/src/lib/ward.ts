import type { Connection } from "@luminyra/console/embed";
import { createWard, SessionOver, type WardProvider } from "@luminyra/console/lib/ward";

// ward is how the console signs in at ward and keeps the session, for the
// tab's life.
export const ward = createWard({ pending: "coffer.oidc", session: "coffer.session" });

// Host is the page that this console is embedded in. actFor makes the session
// it keeps for coffer speak for an organization; one that cannot leaves it
// where it is.
export type Host = Connection & { actFor?: (organization: string) => Promise<void> };

// Acting is the session that coffer and ward are called with: the console's
// own or, embedded, its host's.
interface Acting {
  bearer: () => Promise<string>;
  provider: () => WardProvider | null;
  actFor?: (organization: string) => Promise<void>;
}
let acting: Acting = ward;

// actThrough takes the session of the page this console is embedded in.
export function actThrough({ bearer, ward, actFor }: Host) {
  acting = { bearer, provider: () => ward, actFor };
}

export const bearer = () => acting.bearer();

// switches says whether the session can be made to speak for another
// organization.
export const switches = () => acting.actFor !== undefined;

export interface Organization {
  id: string;
  name: string;
}

// organizations lists the ward organizations of whoever is signed in.
export async function organizations(): Promise<Organization[]> {
  const access = await acting.bearer();
  const p = acting.provider();
  if (!p) throw new SessionOver("not signed in at ward");
  // ward holds a browser to the allowed origins of the app it names.
  const res = await fetch(`${p.issuer.replace(/\/+$/, "")}/v1/me/organizations`, { credentials: "omit", headers: { Authorization: `Bearer ${access}`, "X-Ward-App": p.client_id } });
  if (!res.ok) throw new Error(`ward's organizations: ${res.status} ${res.statusText}`);
  const body: { organizations?: { organization?: { organizationId?: string; name?: string } }[] } = await res.json();
  return (body.organizations ?? []).flatMap(({ organization: o }) => (o?.organizationId ? [{ id: o.organizationId, name: o.name || o.organizationId }] : []));
}

// The organization last worked in, in this browser: a link to an approval
// opens in a new tab, whose sign-in starts outside of any. Empty is one's
// own credentials, and null that nothing was ever picked.
const last = "coffer.organization";

// actFor makes the session speak for an organization, or for none.
export async function actFor(organization: string): Promise<void> {
  if (!acting.actFor) throw new Error("this session cannot change its organization");
  await acting.actFor(organization);
  localStorage.setItem(last, organization);
}

// settle takes a new session to where the last one was: the organization
// picked then or, before any was, the only one there is. When that does not
// work the session stays outside of any. It says whether the session moved.
export async function settle(): Promise<boolean> {
  if (!acting.actFor) return false;
  try {
    let organization = localStorage.getItem(last);
    if (organization === null) {
      const all = await organizations();
      organization = all.length === 1 ? all[0].id : "";
    }
    if (organization) await acting.actFor(organization);
    return organization !== "";
  } catch {
    // Not a member any more, or somebody else's pick.
    return false;
  }
}
