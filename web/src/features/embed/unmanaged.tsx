import { DocumentTitle } from "@luminyra/console/console";
import { ErrorAlert } from "@luminyra/console/error-alert";
import { Section } from "@luminyra/console/section";
import { Button } from "@luminyra/console/ui/button";
import { useTranslation } from "react-i18next";

import { useSession } from "@/context/session";
import { Elsewhere, useElsewhere } from "@/features/auth/elsewhere";
import { switches } from "@/lib/ward";

// Unmanaged takes the place of the pages, in a unified console, where whoever
// is signed in manages no credentials: NoAccess is the same for the console
// that stands alone. The way out is to another organization, or to their own
// credentials.
export function Unmanaged() {
  const { t } = useTranslation();
  const { me, switchTo } = useSession();
  const { here, others, change } = useElsewhere(me, switchTo);
  const title = t("noAccess.title");
  return (
    <Section title={title} description={here ? t("noAccess.inOrganization", { name: here.name }) : t("noAccess.description")}>
      <h1 className="sr-only">{title}</h1>
      <DocumentTitle>{title}</DocumentTitle>
      <ErrorAlert error={change.error} />
      <div className="flex flex-wrap gap-3">
        <Elsewhere others={others} change={change} />
        {me.organization_id && switches() && (
          <Button variant="outline" disabled={change.isPending} onClick={() => change.mutate("")}>
            {t("noAccess.goTo", { name: t("nav.personal") })}
          </Button>
        )}
      </div>
    </Section>
  );
}
