import { DataTable } from "@luminyra/console/data-table/data-table";
import { columns } from "@luminyra/console/lib/table";
import { PageHeader } from "@luminyra/console/page-header";
import { Card } from "@luminyra/console/ui/card";
import { Hint, When } from "@luminyra/console/when";
import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

import { Id } from "@/components/cells";
import { RangeFilter, Filters, PickFilter, TextFilter } from "@luminyra/console/filters";
import { Person } from "@/components/person";
import { State } from "@/components/state";
import { useFilters } from "@luminyra/console/lib/use-filters";
import { useLabel } from "@/hooks/use-label";
import type { AuditEvent } from "@/lib/api";
import { span } from "@/lib/days";
import { allCredentialsQuery, auditQuery, pageSize, usePages } from "@/lib/queries";

const route = getRouteApi("/audit");
const actions = [
  "credential.register", "credential.versions", "credential.activate", "credential.disable", "credential.destroy", "credential.test", "credential.resolve", "credential.rekey",
  "grant.create", "grant.revoke", "grant.delete", "invocation.submit", "invocation.request", "invocation.approve", "invocation.deny", "invocation.claim", "invocation.finish", "invocation.review", "invocation.delete", "result.delete", "manage",
];
const outcomes = ["success", "denied", "failed", "pending"];

// outcomeOf is how an event ended. coffer records a call that is over, but
// whose write nobody knows the result of, as pending too.
const outcomeOf = (e: AuditEvent) => (e.action === "invocation.finish" && e.outcome === "pending" ? "unknown" : e.outcome);

// Audit lists who did what and when, newest first. It is only read.
export function Audit() {
  const { t } = useTranslation();
  const label = useLabel();
  const search = route.useSearch();
  const { set, put, clear, active, key } = useFilters(search);
  const names = new Map(useQuery(allCredentialsQuery).data?.map((c) => [c.id, c.name]));
  const list = usePages(auditQuery({ action: search.action, outcome: search.outcome, actor: search.actor, resource_id: search.resource, ...span(search.from, search.to) }));
  const col = columns<AuditEvent>();
  const cols = col.columns([
    col.display({
      id: "action",
      header: t("audit.action"),
      cell: ({ row: { original: e } }) => (
        <span className="flex flex-col gap-0.5">
          <span className="font-medium">{label("audit.actions", e.action)}</span>
          <Resource event={e} name={names.get(e.resource.id ?? "")} />
        </span>
      ),
    }),
    col.display({
      id: "outcome",
      header: t("audit.outcome"),
      cell: ({ row: { original: e } }) => (
        <span className="flex flex-col gap-1 max-sm:items-end">
          <State group="audit.outcomes" state={outcomeOf(e)} />
          {e.reason && <span className="max-w-56 text-xs text-pretty [overflow-wrap:anywhere] text-muted-foreground">{e.action === "invocation.deny" ? e.reason : label("reasons", e.reason)}</span>}
        </span>
      ),
    }),
    col.display({
      id: "actor",
      header: t("audit.actor"),
      cell: ({ row: { original: e } }) => (
        <span className="flex flex-col max-sm:items-end">
          {e.actor.kind === "user" ? <Person id={e.actor.id} /> : <Id>{e.actor.id}</Id>}
          <span className="text-xs text-muted-foreground">{label("audit.kinds", e.actor.kind)}</span>
        </span>
      ),
    }),
    col.display({
      id: "details",
      header: t("common.details"),
      meta: { className: "max-w-xs", wide: true },
      cell: ({ row: { original: e } }) => {
        const all = { ...e.attrs, ...(e.request_id && { request_id: e.request_id }) };
        if (Object.keys(all).length === 0) return "—";
        const line = Object.entries(all).map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`).join(", ");
        return (
          <Hint content={<span className="block font-mono text-xs whitespace-pre-wrap">{JSON.stringify(all, null, 2)}</span>}>
            <code className="line-clamp-2 font-mono text-xs [overflow-wrap:anywhere] whitespace-normal text-muted-foreground">{line}</code>
          </Hint>
        );
      },
    }),
    col.display({ id: "time", header: t("common.time"), cell: ({ row }) => <When value={row.original.occurred_at} /> }),
  ]);
  return (
    <>
      <PageHeader title={t("nav.pages.audit")} description={t("audit.description")} />
      <Card className="gap-0 py-0">
        <Filters active={active} onClear={clear}>
          <PickFilter label={t("audit.action")} value={search.action} items={actions.map((a) => ({ value: a, label: label("audit.actions", a) }))} onChange={set("action")} />
          <PickFilter label={t("audit.outcome")} value={search.outcome} items={outcomes.map((o) => ({ value: o, label: o === "pending" ? t("audit.pendingOrUnknown") : label("audit.outcomes", o) }))} onChange={set("outcome")} />
          <TextFilter label={t("audit.actorId")} value={search.actor} onChange={set("actor")} />
          <TextFilter label={t("audit.resourceId")} value={search.resource} onChange={set("resource")} />
          <RangeFilter label={t("filters.dates")} from={search.from} to={search.to} onChange={(from, to) => put({ from, to })} />
        </Filters>
        <DataTable error={list.error} key={key} columns={cols} rowId={(e) => e.id} loading={list.loading} empty={active ? t("common.noMatches") : t("audit.empty")} pageSize={pageSize} cursor={list.cursor} />
      </Card>
    </>
  );
}

// Resource names what an event is about, with a link to its page. A refused
// call is about no more than an action.
function Resource({ event: { action, resource: r }, name }: { event: AuditEvent; name?: string }) {
  const { t } = useTranslation();
  const label = useLabel();
  const className = "font-mono text-xs text-link [overflow-wrap:anywhere]";
  if (!r.id) return null;
  if (r.type === "credential") return <Link to="/credentials/$credential" params={{ credential: r.id }} className={className}>{name ?? r.id}</Link>;
  if (r.type === "invocation" && action !== "invocation.delete") return <Link to="/invocations/$invocation" params={{ invocation: r.id }} className={className}>{r.id}</Link>;
  if (r.type === "action") return <span className="text-xs text-muted-foreground">{r.id === "invalid" ? t("audit.noAction") : label("actions", r.id)}</span>;
  return <span className="font-mono text-xs [overflow-wrap:anywhere] text-muted-foreground">{r.id}</span>;
}
