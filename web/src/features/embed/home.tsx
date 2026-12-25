import { HomeBody } from "@luminyra/console/embed";
import { moreLink, Todo } from "@luminyra/console/overview";
import { When } from "@luminyra/console/when";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { CircleHelp, CircleX, FileCheck2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { useSession } from "@/context/session";
import { useLabel } from "@/hooks/use-label";
import { recent } from "@/lib/days";
import { approvalsQuery, failedQuery, organizationsQuery, unreviewedQuery } from "@/lib/queries";
import { switches } from "@/lib/ward";

const days = 7;

// Home is coffer on the first page of a unified console: the calls that wait
// for a decision, and those that failed lately or whose result nobody knows.
// They are of the organization that the session speaks for, which it names.
export function Home() {
  const { t } = useTranslation();
  const { me } = useSession();
  const organizations = useQuery({ ...organizationsQuery, enabled: switches() }).data;
  const id = me.organization_id ?? "";
  const name = id ? (organizations?.find((o) => o.id === id)?.name ?? id) : t("nav.personal");
  return (
    <>
      <p className="truncate border-b bg-muted/40 px-4 py-2 text-xs text-muted-foreground sm:px-5">{t("embedded.of", { name })}</p>
      {me.manager ? <Calls /> : <p className="px-4 py-4 text-sm text-pretty text-muted-foreground sm:px-5">{t("noAccess.inOrganization", { name })}</p>}
    </>
  );
}

function Calls() {
  const { t } = useTranslation();
  const label = useLabel();
  const waiting = useInfiniteQuery({ ...approvalsQuery, refetchInterval: 60_000 });
  const unknown = useQuery(unreviewedQuery);
  const failed = useQuery(failedQuery);
  // Lists begin with the newest, and may go on after what was read of them.
  const calls = waiting.data?.pages.flatMap((p) => p.items) ?? [];
  const oldest = waiting.hasNextPage ? undefined : calls.at(-1);
  const next = calls.flatMap((v) => v.approval?.expires_at ?? []).sort()[0];
  const lost = unknown.data?.items.length ?? 0;
  const failures = recent(failed.data?.items ?? [], days);
  const more = { waiting: waiting.hasNextPage, lost: !!unknown.data?.next, failures: !!failed.data?.next && failures.length === failed.data.items.length };
  const count = (n: number, more: boolean) => (more ? `${n}+` : String(n));
  return (
    <HomeBody
      loading={!waiting.data || !unknown.data || !failed.data}
      error={waiting.data && unknown.data && failed.data ? null : (waiting.error ?? unknown.error ?? failed.error)}
      figures={[
        { label: t("approval.figures.waiting"), value: count(calls.length, more.waiting), tone: calls.length ? "warn" : undefined },
        { label: t("approval.figures.unknown"), value: count(lost, more.lost), tone: lost ? "bad" : undefined },
        { label: t("embedded.failed", { count: days }), value: count(failures.length, more.failures) },
      ]}
      count={calls.length + lost + failures.length}
      done={t("embedded.done")}
    >
      {calls.length > 0 && (
        <Todo icon={<FileCheck2 />} title={more.waiting ? t("nav.waitingMore", { count: calls.length }) : t("nav.waiting", { count: calls.length })} action={<Link to="/" className={moreLink}>{t("approval.review")}</Link>}>
          {oldest && <>{t("embedded.oldest")} <When value={oldest.created_at} ago /></>}
          {oldest && next && " · "}
          {next && <>{t("approval.figures.next")} <When value={next} ago /></>}
        </Todo>
      )}
      {lost > 0 && (
        <Todo tone="bad" icon={<CircleHelp />} title={t("embedded.unknown", { count: lost, shown: count(lost, more.lost) })} action={<Link to="/invocations" search={{ state: "unknown" }} className={moreLink}>{t("embedded.check")}</Link>}>
          {t("approval.figures.check")}
        </Todo>
      )}
      {failures.length > 0 && (
        <Todo icon={<CircleX />} title={t("embedded.failures", { count: failures.length, shown: count(failures.length, more.failures) })} action={<Link to="/invocations" search={{ state: "failed" }} className={moreLink}>{t("embedded.see")}</Link>}>
          {t("embedded.last")} <When value={failures[0].created_at} ago />
          {failures[0].reason && ` · ${label("reasons", failures[0].reason)}`}
        </Todo>
      )}
    </HomeBody>
  );
}
