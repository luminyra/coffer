import { Crumbs } from "@luminyra/console/crumbs";
import { useQuery } from "@tanstack/react-query";
import { useLocation } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

import { nav, within } from "@/components/layout/nav";
import { useLabel } from "@/hooks/use-label";
import { credentialQuery, invocationQuery } from "@/lib/queries";

// useName names what a page is of: a credential by its name, and a call by its
// action, once they are known.
function useName(pathname: string) {
  const label = useLabel();
  const id = decodeURIComponent(pathname.split("/")[2] ?? "");
  const credential = useQuery({ ...credentialQuery(id), enabled: pathname.startsWith("/credentials/") });
  const call = useQuery({ ...invocationQuery(id), enabled: /^\/(approvals|invocations)\//.test(pathname) });
  return (page: string, id: string) => (page === "credentials" ? credential.data?.name : call.data && label("actions", call.data.action)) ?? id;
}

// PageCrumbs leads back from an item's page to its list; a list is named by
// its title alone.
export function PageCrumbs() {
  const { t } = useTranslation();
  const pathname = useLocation({ select: (l) => l.pathname });
  const nameOf = useName(pathname);
  const item = nav.flatMap((g) => g.items).find((i) => within(pathname, i));
  if (!item || pathname === item.to) return null;
  const id = decodeURIComponent(pathname.split("/").at(-1) ?? "");
  const list = { label: t(`nav.pages.${item.label}`), to: item.to };
  return <Crumbs items={[list, { label: nameOf(item.label, id) }]} back={list} />;
}
