import { DataTable } from "@luminyra/console/data-table/data-table";
import { columns } from "@luminyra/console/lib/table";
import { moreLink, Todo, Todos } from "@luminyra/console/overview";
import { PageHeader } from "@luminyra/console/page-header";
import { Figure, Figures, Section } from "@luminyra/console/section";
import { Badge } from "@luminyra/console/ui/badge";
import { Button } from "@luminyra/console/ui/button";
import { When } from "@luminyra/console/when";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { CircleHelp, FileCheck2, KeyRound, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Id, narrowHidden, pinned, TitleCell } from "@/components/cells";
import { Machine } from "@/components/person";
import { notice } from "@/features/credentials/state";
import { useTarget } from "@/features/invocations/target";
import { actionIcon } from "@/lib/icons";
import { useLabel } from "@/hooks/use-label";
import type { Invocation } from "@/lib/api";
import { soon } from "@/lib/days";
import { allCredentialsQuery, allGrantsQuery, approvalsQuery, most, pageSize, unreviewedQuery, usePages } from "@/lib/queries";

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
          <TitleCell icon={actionIcon(v.action)} title={<span className="group-hover:text-brand-ink">{label("actions", v.action)}</span>} sub={targetOf(v)} />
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
      <Standing />
      <div className="flex flex-col gap-5">
        <Attention />
        <Section flush title={t("approval.queue")} description={t("approval.queueHint")}>
          <DataTable error={list.error} columns={cols} rowId={(v) => v.id} loading={list.loading} empty={t("approval.empty")} pageSize={pageSize} cursor={list.cursor} />
        </Section>
      </div>
    </>
  );
}

// atMost writes a count of a list that was read up to so many, and may go on.
const atMost = (n: number, whole: boolean) => (whole ? String(n) : `${n}+`);

// Standing is how things are: what waits, what nobody knows the end of, and
// what the machines may use.
function Standing() {
  const { t } = useTranslation();
  const waiting = useInfiniteQuery(approvalsQuery);
  const unknown = useQuery(unreviewedQuery);
  const credentials = useQuery(allCredentialsQuery);
  const grants = useQuery(allGrantsQuery);
  const calls = waiting.data?.pages.flatMap((p) => p.items) ?? [];
  const next = calls.flatMap((v) => v.approval?.expires_at ?? []).sort()[0];
  const usable = (credentials.data ?? []).filter((c) => c.active);
  const renew = usable.filter((c) => soon(c.expires_at, notice)).length;
  const live = (grants.data ?? []).filter((g) => g.live);
  const unattended = live.filter((g) => g.warning).length;
  const lost = unknown.data?.items.length ?? 0;
  return (
    <Figures className="mb-5">
      <Figure icon={FileCheck2} label={t("approval.figures.waiting")} loading={waiting.isPending} value={waiting.data ? atMost(calls.length, !waiting.hasNextPage) : "—"} sub={next ? <>{t("approval.figures.next")} <When value={next} ago /></> : waiting.data && t("approval.figures.none")} />
      <Figure icon={CircleHelp} label={t("approval.figures.unknown")} loading={unknown.isPending} value={unknown.data ? atMost(lost, !unknown.data.next) : "—"} tone={lost ? "alert" : undefined} sub={unknown.data && t(lost ? "approval.figures.check" : "approval.figures.allKnown")} />
      <Figure icon={KeyRound} label={t("approval.figures.credentials")} loading={credentials.isPending} value={credentials.data ? atMost(usable.length, credentials.data.length < most) : "—"} sub={credentials.data && (renew ? t("approval.figures.renew", { count: renew }) : t("approval.figures.noneExpires", { count: notice }))} />
      <Figure icon={ShieldCheck} label={t("approval.figures.grants")} loading={grants.isPending} value={grants.data ? atMost(live.length, grants.data.length < most) : "—"} sub={grants.data && (unattended ? t("approval.figures.unattended", { count: unattended }) : t("approval.figures.attended"))} />
    </Figures>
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
  const calls = unknown?.items ?? [];
  if (credentials.length === 0 && calls.length === 0) return null;
  return (
    <Todos title={t("approval.todo")} count={calls.length + credentials.length} done="" action={unknown?.next && <Link to="/invocations" search={{ state: "unknown" }} className={moreLink}>{t("approval.unknownAll")}</Link>}>
      {calls.map((v) => (
        <Todo key={v.id} tone="bad" icon={<CircleHelp />} title={`${label("actions", v.action)} ${targetOf(v)}`} action={<Link to="/invocations/$invocation" params={{ invocation: v.id }} className={moreLink}>{t("approval.check")}</Link>}>
          {t("approval.unknown")} · <When value={v.created_at} ago />
        </Todo>
      ))}
      {credentials.map((c) => (
        <Todo key={c.id} tone={soon(c.expires_at, 0) ? "bad" : "warn"} icon={<KeyRound />} title={c.name} action={<Link to="/credentials/$credential" params={{ credential: c.id }} className={moreLink}>{t("approval.renew")}</Link>}>
          {t(soon(c.expires_at, 0) ? "credentials.states.expired" : "credentials.states.expiring")} · <When value={c.expires_at} ago />
        </Todo>
      ))}
    </Todos>
  );
}
