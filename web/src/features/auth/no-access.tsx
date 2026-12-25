import { entryButton, EntryPage } from "@luminyra/console/entry-page";
import { Button } from "@luminyra/console/ui/button";
import { LogOut } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Elsewhere, useElsewhere } from "@/features/auth/elsewhere";
import type { Me } from "@/lib/api";

// NoAccess is what someone signed in at ward sees where they manage no
// credentials: they lack the role. They may have it in another organization.
export function NoAccess({ me, onSwitch, onSignOut }: { me: Me; onSwitch: (organization: string) => Promise<void>; onSignOut: () => void }) {
  const { t } = useTranslation();
  const { here, others, change } = useElsewhere(me, onSwitch);
  return (
    <EntryPage title={t("noAccess.title")} hint={here ? t("noAccess.inOrganization", { name: here.name }) : t("noAccess.description")} detail={me.name || me.id} error={change.error?.message}>
      <Elsewhere others={others} change={change} className={entryButton} />
      <Button className={entryButton} onClick={onSignOut}>
        <LogOut data-icon="inline-start" />
        {t("noAccess.signOut")}
      </Button>
    </EntryPage>
  );
}
