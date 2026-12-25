import { DataTable } from "@luminyra/console/data-table/data-table";
import { columns } from "@luminyra/console/lib/table";
import { PageHeader } from "@luminyra/console/page-header";
import { Button } from "@luminyra/console/ui/button";
import { Card } from "@luminyra/console/ui/card";
import { When } from "@luminyra/console/when";
import { Link } from "@tanstack/react-router";
import { KeyRound, Plus } from "lucide-react";
import { useTranslation } from "react-i18next";

import { narrowHidden, TitleCell } from "@/components/cells";
import { State } from "@/components/state";
import { RegisterDialog } from "@/features/credentials/secret-dialog";
import { stateOf } from "@/features/credentials/state";
import type { Credential } from "@/lib/api";
import { credentialsQuery, pageSize, usePages } from "@/lib/queries";

// Credentials lists what is stored for the organization, without any secret.
export function Credentials() {
  const { t } = useTranslation();
  const list = usePages(credentialsQuery);
  const col = columns<Credential>();
  const cols = col.columns([
    col.display({
      id: "name",
      header: t("common.name"),
      meta: { className: "sm:min-w-44" },
      cell: ({ row: { original: c } }) => (
        <Link to="/credentials/$credential" params={{ credential: c.id }} className="group block rounded-sm outline-ring focus-visible:outline-2">
          <TitleCell icon={KeyRound} title={<span className="group-hover:text-brand-ink">{c.name}</span>} sub={c.provider} />
        </Link>
      ),
    }),
    col.display({ id: "state", header: t("common.state"), cell: ({ row }) => <State group="credentials.states" state={stateOf(row.original)} /> }),
    col.display({ id: "version", header: t("credentials.version"), meta: { align: "right" }, cell: ({ row }) => <span className="tabular-nums">{row.original.version}</span> }),
    col.display({ id: "expires", header: t("common.expires"), cell: ({ row: { original: c } }) => (c.expires_at ? <When value={c.expires_at} /> : <span className="text-muted-foreground">{t("credentials.noExpiry")}</span>) }),
    col.display({ id: "used", header: t("credentials.lastUsed"), cell: ({ row: { original: c } }) => (c.last_used_at ? <When value={c.last_used_at} ago /> : <span className="text-muted-foreground">{t("credentials.neverUsed")}</span>) }),
    col.display({ id: "created", header: t("common.created"), meta: { className: narrowHidden }, cell: ({ row }) => <When value={row.original.created_at} /> }),
  ]);
  return (
    <>
      <PageHeader
        title={t("nav.pages.credentials")}
        description={t("credentials.description")}
        actions={
          <RegisterDialog
            trigger={
              <Button>
                <Plus data-icon="inline-start" />
                {t("credentials.register")}
              </Button>
            }
          />
        }
      />
      <Card className="gap-0 py-0">
        <DataTable error={list.error} columns={cols} rowId={(c) => c.id} loading={list.loading} empty={t("credentials.empty")} pageSize={pageSize} cursor={list.cursor} />
      </Card>
    </>
  );
}
