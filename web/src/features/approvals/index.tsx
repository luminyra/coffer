import { DataTable } from "@luminyra/console/data-table/data-table";
import { columns } from "@luminyra/console/lib/table";
import { PageHeader } from "@luminyra/console/page-header";
import { Badge } from "@luminyra/console/ui/badge";
import { Button } from "@luminyra/console/ui/button";
import { Card } from "@luminyra/console/ui/card";
import { When } from "@luminyra/console/when";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

import { Id, narrowHidden, pinned, TitleCell } from "@/components/cells";
import { Note } from "@/components/note";
import { Machine } from "@/components/person";
import { notice } from "@/features/credentials/state";
import { useTarget } from "@/features/invocations/target";
import { useLabel } from "@/hooks/use-label";
import type { Invocation } from "@/lib/api";
import { soon } from "@/lib/days";
import { allCredentialsQuery, approvalsQuery, pageSize, unreviewedQuery, usePages } from "@/lib/queries";

// Approvals is the home page: what machines wait to have decided. A decision
// is made on the page of the invocation, where all of it is shown.
export function Approvals() {
  const { t } = useTranslation();
  const label = useLabel();
  const targetOf = useTarget();
  const list = usePages(approvalsQuery);
  const col = columns<Invocation>();
  const cols = col.columns([
    col.display({
      id: "action",
      header: t("invocations.action"),
      meta: { className: "sm:min-w-44" },
      cell: ({ row: { original: v } }) => (
        <Link to="/approvals/$invocation" params={{ invocation: v.id }} className="group block rounded-sm outline-ring focus-visible:outline-2">
          <TitleCell title={<span className="group-hover:text-brand-ink">{label("actions", v.action)}</span>} sub={targetOf(v)} />
        </Link>
      ),
    }),
    col.display({ id: "machine", header: t("invocations.machine"), meta: { className: "max-w-72 sm:min-w-44", wide: true }, cell: ({ row: { original: v } }) => <Machine id={v.actor ?? ""} name={v.actor_name} hidden={v.hidden?.actor_name} short /> }),
    col.display({ id: "credential", header: t("invocations.credential"), meta: { className: narrowHidden }, cell: ({ row }) => <Id>{row.original.credential}</Id> }),
    col.display({
      id: "asked",
      header: t("invocations.asked"),
      cell: ({ row: { original: v } }) => (
        <span className="flex flex-wrap items-center gap-2 max-sm:justify-end">
          <When value={v.created_at} ago />
          {v.hidden && <Badge variant="warning">{t("approval.hiddenShort")}</Badge>}
        </span>
      ),
    }),
    col.display({ id: "until", header: t("approval.until"), cell: ({ row }) => <When value={row.original.approval?.expires_at} ago /> }),
    col.display({
      id: "review",
      header: () => <span className="sr-only">{t("common.actions")}</span>,
      meta: { align: "right", className: pinned },
      cell: ({ row: { original: v } }) => (
        <Button size="sm" variant="outline" nativeButton={false} render={<Link to="/approvals/$invocation" params={{ invocation: v.id }} aria-label={t("approval.reviewOf", { name: `${label("actions", v.action)} ${targetOf(v)}` })} />}>
          {t("approval.review")}
        </Button>
      ),
    }),
  ]);
  return (
    <>
      <PageHeader title={t("nav.pages.approvals")} description={t("approval.description")} />
      <Attention />
      <Card className="gap-0 py-0">
        <DataTable error={list.error} columns={cols} rowId={(v) => v.id} loading={list.loading} empty={t("approval.empty")} pageSize={pageSize} cursor={list.cursor} />
      </Card>
    </>
  );
}

// Attention names what else needs a manager: credentials about to expire,
// and writes of which nobody knows whether they happened.
function Attention() {
  const { t } = useTranslation();
  const label = useLabel();
  const targetOf = useTarget();
  const credentials = (useQuery(allCredentialsQuery).data ?? []).filter((c) => c.active && soon(c.expires_at, notice));
  const unknown = useQuery(unreviewedQuery).data;
  if (credentials.length === 0 && !unknown?.items.length) return null;
  const link = "font-medium text-link underline underline-offset-4";
  return (
    <div className="mb-5 flex flex-col gap-3">
      {!!unknown?.items.length && (
        <Note alarm title={t("approval.unknown")}>
          <ul className="flex flex-col gap-1">
            {unknown.items.map((v) => (
              <li key={v.id}>
                <Link to="/invocations/$invocation" params={{ invocation: v.id }} className={link}>
                  {label("actions", v.action)} {targetOf(v)}
                </Link>{" "}
                · <When value={v.created_at} ago />
              </li>
            ))}
          </ul>
          {unknown.next && (
            <Link to="/invocations" search={{ state: "unknown" }} className={link}>
              {t("approval.unknownAll")}
            </Link>
          )}
        </Note>
      )}
      {credentials.length > 0 && (
        <Note alarm title={t("approval.expiring")}>
          <ul className="flex flex-col gap-1">
            {credentials.map((c) => (
              <li key={c.id}>
                <Link to="/credentials/$credential" params={{ credential: c.id }} className={link}>
                  {c.name}
                </Link>{" "}
                · {t(soon(c.expires_at, 0) ? "credentials.states.expired" : "credentials.states.expiring")} · <When value={c.expires_at} ago />
              </li>
            ))}
          </ul>
        </Note>
      )}
    </div>
  );
}
