import { ConfirmDialog } from "@luminyra/console/confirm-dialog";
import { DataTable } from "@luminyra/console/data-table/data-table";
import { columns } from "@luminyra/console/lib/table";
import { PageHeader } from "@luminyra/console/page-header";
import { Badge } from "@luminyra/console/ui/badge";
import { Button } from "@luminyra/console/ui/button";
import { Card } from "@luminyra/console/ui/card";
import { When } from "@luminyra/console/when";
import { useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

import { TitleCell } from "@/components/cells";
import { Filters, PickFilter, TextFilter } from "@/components/filters";
import { Note } from "@/components/note";
import { Machine, Person } from "@/components/person";
import { State } from "@/components/state";
import { CreateGrant } from "@/features/grants/create-grant";
import { scopeText } from "@/features/invocations/target";
import { useFilters } from "@/hooks/use-filters";
import { useLabel } from "@/hooks/use-label";
import { api, enc, type Grant } from "@/lib/api";
import { soon } from "@/lib/days";
import { allCredentialsQuery, grantsQuery, pageSize, usePages } from "@/lib/queries";

const route = getRouteApi("/grants");

// grantState is a word for whether a grant lets anything happen. One that
// ended without being revoked or expired lost its credential, or its action
// has changed.
function grantState(g: Grant): string {
  if (g.revoked_at) return "revoked";
  if (soon(g.expires_at, 0)) return "expired";
  return g.live ? "live" : "ended";
}

// Grants lists who may do what with which credential, until when.
export function Grants() {
  const { t } = useTranslation();
  const label = useLabel();
  const search = route.useSearch();
  const { set, clear, active, key } = useFilters(search);
  const credentials = useQuery(allCredentialsQuery).data ?? [];
  const list = usePages(grantsQuery({ subject: search.subject, credential_id: search.credential }));
  const unattended = list.cursor.pages.flat().some((g) => g.live && g.warning);
  const col = columns<Grant>();
  const cols = col.columns([
    col.display({ id: "subject", header: t("grants.subject"), meta: { className: "max-w-72 sm:min-w-44" }, cell: ({ row: { original: g } }) => <Machine id={g.subject} name={g.subject_name} hidden={g.hidden?.subject_name} short /> }),
    col.display({
      id: "action",
      header: t("invocations.action"),
      cell: ({ row: { original: g } }) => <TitleCell title={label("actions", g.action)} sub={t("grants.with", { name: g.credential })} />,
    }),
    col.display({
      id: "scope",
      header: t("grants.scope"),
      meta: { className: "sm:min-w-44", wide: true },
      cell: ({ row: { original: g } }) => (
        <ul className="flex flex-col font-mono text-[13px]">
          {Object.entries(g.constraints).flatMap(([name, values]) => values.map((v) => (
            <li key={`${name} ${v.value}`} title={`${name} ${v.value}`} className="[overflow-wrap:anywhere]">
              {scopeText(v)}
            </li>
          )))}
        </ul>
      ),
    }),
    col.display({
      id: "approval",
      header: t("grants.approval"),
      cell: ({ row: { original: g } }) => (g.approval ? t("grants.each") : g.warning ? <Badge variant="warning">{t("grants.none")}</Badge> : <span className="text-muted-foreground">{t("grants.none")}</span>),
    }),
    col.display({
      id: "state",
      header: t("common.state"),
      cell: ({ row: { original: g } }) => (
        <span className="flex flex-col gap-1 text-xs max-sm:items-end">
          <State group="grants.states" state={grantState(g)} />
          {g.revoked_at && <Person id={g.revoked_by} />}
        </span>
      ),
    }),
    col.display({
      id: "expires",
      header: t("common.expires"),
      cell: ({ row: { original: g } }) => (
        <span className="flex flex-col gap-0.5 max-sm:items-end">
          <When value={g.expires_at} />
          <span className="text-xs text-muted-foreground">
            {t("grants.grantor")} <Person id={g.grantor} />
          </span>
        </span>
      ),
    }),
    col.display({
      id: "actions",
      header: () => <span className="sr-only">{t("common.actions")}</span>,
      meta: { align: "right" },
      cell: ({ row: { original: g } }) =>
        !g.revoked_at &&
        !soon(g.expires_at, 0) && (
          <ConfirmDialog
            trigger={<Button size="sm" variant="quietDanger" aria-label={t("grants.revokeOf", { name: `${label("actions", g.action)}, ${g.subject}` })}>{t("grants.revoke")}</Button>}
            title={t("grants.revokeTitle")}
            description={t("grants.revokeHint")}
            confirmLabel={t("grants.revoke")}
            done={t("grants.revoked")}
            onConfirm={() => api.post(`/v1/grants/${enc(g.id)}/revoke`)}
          >
            <div className="flex flex-col gap-3 text-sm">
              <Machine id={g.subject} name={g.subject_name} hidden={g.hidden?.subject_name} />
              <p>
                {label("actions", g.action)} · {t("grants.with", { name: g.credential })}
              </p>
            </div>
          </ConfirmDialog>
        ),
    }),
  ]);
  return (
    <>
      <PageHeader title={t("nav.pages.grants")} description={t("grants.description")} actions={<CreateGrant />} />
      {unattended && (
        <Note alarm title={t("grants.unattendedTitle")} className="mb-5">
          {t("grants.unattended")}
        </Note>
      )}
      <Card className="gap-0 py-0">
        <Filters active={active} onClear={clear} search={<TextFilter label={t("invocations.machineId")} value={search.subject} onChange={set("subject")} />}>
          <PickFilter label={t("invocations.credential")} value={search.credential} items={credentials.map((c) => ({ value: c.id, label: c.name }))} onChange={set("credential")} />
        </Filters>
        <DataTable error={list.error} key={key} columns={cols} rowId={(g) => g.id} loading={list.loading} empty={active ? t("common.noMatches") : t("grants.empty")} pageSize={pageSize} cursor={list.cursor} />
      </Card>
    </>
  );
}
