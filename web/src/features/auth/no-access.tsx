import { entryButton, EntryPage } from "@luminyra/console/entry-page";
import { Button } from "@luminyra/console/ui/button";
import { Spinner } from "@luminyra/console/ui/spinner";
import { useMutation, useQuery } from "@tanstack/react-query";
import { LogOut } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { Me } from "@/lib/api";
import { organizationsQuery } from "@/lib/queries";

// NoAccess is what someone signed in at ward sees where they manage no
// credentials: they lack the role. They may have it in another organization.
export function NoAccess({ me, onSwitch, onSignOut }: { me: Me; onSwitch: (organization: string) => Promise<void>; onSignOut: () => void }) {
  const { t } = useTranslation();
  const organizations = useQuery(organizationsQuery).data ?? [];
  const change = useMutation({ mutationKey: ["me", "organization"], meta: { inline: true, invalidates: false }, mutationFn: onSwitch });
  const here = organizations.find((o) => o.id === me.organization_id);
  const others = organizations.filter((o) => o.id !== me.organization_id);
  return (
    <EntryPage title={t("noAccess.title")} hint={here ? t("noAccess.inOrganization", { name: here.name }) : t("noAccess.description")} detail={me.name || me.id} error={change.error?.message}>
      {others.map((o) => (
        <Button key={o.id} className={entryButton} variant="outline" disabled={change.isPending} onClick={() => change.mutate(o.id)}>
          {change.isPending && change.variables === o.id && <Spinner data-icon="inline-start" />}
          <span className="truncate">{t("noAccess.goTo", { name: o.name })}</span>
        </Button>
      ))}
      <Button className={entryButton} onClick={onSignOut}>
        <LogOut data-icon="inline-start" />
        {t("noAccess.signOut")}
      </Button>
    </EntryPage>
  );
}
