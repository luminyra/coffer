import { Button } from "@luminyra/console/ui/button";
import { Spinner } from "@luminyra/console/ui/spinner";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import type { Me } from "@/lib/api";
import { organizationsQuery } from "@/lib/queries";
import { type Organization, switches } from "@/lib/ward";

// useElsewhere is where someone who manages nothing here may be a manager:
// their other organizations, and the switch to one of them. here is the
// organization they are in, if it is known.
export function useElsewhere(me: Me, onSwitch: (organization: string) => Promise<void>) {
  const { data = [] } = useQuery({ ...organizationsQuery, enabled: switches() });
  const change = useMutation({ mutationKey: ["me", "organization"], meta: { inline: true, invalidates: false }, mutationFn: onSwitch });
  return { here: data.find((o) => o.id === me.organization_id), others: data.filter((o) => o.id !== me.organization_id), change };
}

// Elsewhere has a button for each of them.
export function Elsewhere({ others, change, className }: { others: Organization[]; change: ReturnType<typeof useElsewhere>["change"]; className?: string }) {
  const { t } = useTranslation();
  return others.map((o) => (
    <Button key={o.id} className={className} variant="outline" disabled={change.isPending} onClick={() => change.mutate(o.id)}>
      {change.isPending && change.variables === o.id && <Spinner data-icon="inline-start" />}
      <span className="truncate">{t("noAccess.goTo", { name: o.name })}</span>
    </Button>
  ));
}
