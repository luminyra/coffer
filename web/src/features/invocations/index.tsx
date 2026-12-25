import { DataTable } from "@luminyra/console/data-table/data-table";
import { columns } from "@luminyra/console/lib/table";
import { PageHeader } from "@luminyra/console/page-header";
import { Badge } from "@luminyra/console/ui/badge";
import { Card } from "@luminyra/console/ui/card";
import { When } from "@luminyra/console/when";
import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

import { Id, narrowHidden, TitleCell } from "@/components/cells";
import { Filters, PickFilter, TextFilter } from "@luminyra/console/filters";
import { Machine } from "@/components/person";
import { State } from "@/components/state";
import { useTarget } from "@/features/invocations/target";
import { useFilters } from "@luminyra/console/lib/use-filters";
import { actionIcon } from "@/lib/icons";
import { useLabel } from "@/hooks/use-label";
import type { Invocation } from "@/lib/api";
import { allCredentialsQuery, invocationsQuery, pageSize, providersQuery, usePages } from "@/lib/queries";

const route = getRouteApi("/invocations");
const states = ["waiting", "approved", "denied", "pending", "success", "failed", "unknown"];

// Invocations lists every call that a grant allowed, newest first, and what
// became of it.
export function Invocations() {
  const { t } = useTranslation();
  const label = useLabel();
  const targetOf = useTarget();
  const search = route.useSearch();
  const { set, clear, active, key } = useFilters(search);
  const actions = (useQuery(providersQuery).data ?? []).flatMap((p) => p.actions);
  const credentials = useQuery(allCredentialsQuery).data ?? [];
  const { credential, ...rest } = search;
  const list = usePages(invocationsQuery({ ...rest, credential_id: credential }));
  const col = columns<Invocation>();
  const cols = col.columns([
    col.display({
      id: "action",
      header: t("invocations.action"),
      meta: { className: "sm:min-w-44" },
      cell: ({ row: { original: v } }) => (
        <Link to="/invocations/$invocation" params={{ invocation: v.id }} className="group block rounded-sm outline-ring focus-visible:outline-2">
          <TitleCell icon={actionIcon(v.action)} title={<span className="group-hover:text-brand-ink">{label("actions", v.action)}</span>} sub={targetOf(v) || t("invocations.removed")} />
        </Link>
      ),
    }),
    col.display({
      id: "state",
      header: t("common.state"),
      cell: ({ row: { original: v } }) => (
        <span className="flex flex-col gap-1 max-sm:items-end">
          <State group="invocations.states" state={v.state} pulse={v.state === "pending"} />
          {v.reason && v.state !== "denied" && <span className="text-xs text-muted-foreground">{label("reasons", v.reason)}</span>}
          {v.state === "unknown" && (v.review ? <Badge variant="outline">{t("invocations.reviewed")}</Badge> : <Badge variant="warning">{t("invocations.toReview")}</Badge>)}
        </span>
      ),
    }),
    col.display({ id: "machine", header: t("invocations.machine"), meta: { className: "max-w-72 sm:min-w-44", wide: true }, cell: ({ row: { original: v } }) => <Machine id={v.actor ?? ""} name={v.actor_name} hidden={v.hidden?.actor_name} short /> }),
    col.display({ id: "credential", header: t("invocations.credential"), meta: { className: narrowHidden }, cell: ({ row }) => <Id>{row.original.credential}</Id> }),
    col.display({ id: "time", header: t("invocations.asked"), cell: ({ row }) => <When value={row.original.created_at} /> }),
  ]);
  return (
    <>
      <PageHeader title={t("nav.pages.invocations")} description={t("invocations.description")} />
      <Card className="gap-0 py-0">
        <Filters active={active} onClear={clear} search={<TextFilter label={t("invocations.machineId")} value={search.actor} onChange={set("actor")} />}>
          <PickFilter label={t("invocations.action")} value={search.action} items={actions.map((a) => ({ value: a.name, label: label("actions", a.name) }))} onChange={set("action")} />
          <PickFilter label={t("common.state")} value={search.state} items={states.map((s) => ({ value: s, label: label("invocations.states", s) }))} onChange={set("state")} />
          <PickFilter label={t("invocations.credential")} value={credential} items={credentials.map((c) => ({ value: c.id, label: c.name }))} onChange={set("credential")} />
        </Filters>
        <DataTable error={list.error} key={key} columns={cols} rowId={(v) => v.id} loading={list.loading} empty={active ? t("common.noMatches") : t("invocations.empty")} pageSize={pageSize} cursor={list.cursor} />
      </Card>
    </>
  );
}
