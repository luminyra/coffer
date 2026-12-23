import { Copyable, type Fact, Facts } from "@luminyra/console/facts";
import { PageHeader } from "@luminyra/console/page-header";
import { Section } from "@luminyra/console/section";
import { When } from "@luminyra/console/when";
import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";

import { Detail } from "@/components/detail";
import { Note } from "@/components/note";
import { Machine, Person } from "@/components/person";
import { PlainText } from "@/components/plain-text";
import { State } from "@/components/state";
import { Decision } from "@/features/invocations/decision";
import { ReviewDialog } from "@/features/invocations/review-dialog";
import { useTarget } from "@/features/invocations/target";
import { useLabel } from "@/hooks/use-label";
import type { Invocation, Param } from "@/lib/api";
import { type Hidden, hiddenIn, length, turns } from "@/lib/marks";
import { invocationQuery, providersQuery } from "@/lib/queries";

// An approval's link and the list of invocations lead to the same page, each
// under its own item of the navigation.
export const ApprovalPage = InvocationPage;

// InvocationPage is all that coffer knows of a call. While it waits, that is
// what a manager decides about, so nothing of it is cut, folded or rendered.
export function InvocationPage() {
  const { invocation: id } = useParams({ strict: false });
  const { t } = useTranslation();
  const q = useQuery(invocationQuery(id!));
  return (
    <Detail query={q} title={t("invocations.one")}>
      {(v) => <Shown key={v.id} invocation={v} />}
    </Detail>
  );
}

function Shown({ invocation: v }: { invocation: Invocation }) {
  const { t } = useTranslation();
  const label = useLabel();
  const action = (useQuery(providersQuery).data ?? []).flatMap((p) => p.actions).find((a) => a.name === v.action);
  const params = Object.entries(v.params ?? {});
  // What a machine wrote is counted here, too: see lib/marks.
  const hidden = hiddenIn(v.actor_name ?? "", v.hidden?.actor_name) + params.reduce((n, [name, value]) => n + hiddenIn(String(value), v.hidden?.[`params.${name}`]), 0);
  const turned = turns(v.actor_name ?? "") || params.some(([, value]) => turns(String(value)));
  const target = useTarget()(v);
  const undecided = v.state === "waiting";
  return (
    <>
      <PageHeader title={label("actions", v.action)} description={target || undefined} badges={<State group="invocations.states" state={v.state} pulse={v.state === "pending"} />} actions={v.state === "unknown" && !v.review && <ReviewDialog invocation={v} />} />
      <div className="flex flex-col gap-5">
        {v.state === "unknown" && !v.review && (
          <Note alarm title={t("invocations.unknown")}>
            {t("invocations.unknownHint")}
          </Note>
        )}
        {hidden > 0 && (
          <Note alarm title={t("approval.hidden", { count: hidden })}>
            {t("approval.hiddenHint")}
          </Note>
        )}
        {turned && (
          <Note alarm title={t("approval.turned")}>
            {t("approval.turnedHint")}
          </Note>
        )}
        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
          <Section title={t("invocations.who")} className="xl:order-last xl:col-span-4">
            <Facts align="end" items={factsOf()} />
          </Section>
          <div className="flex min-w-0 flex-col gap-5 xl:col-span-8">
            <Section title={undecided ? t("approval.content") : t("invocations.content")} description={params.length > 0 ? t("approval.contentHint") : undefined}>
              {params.length === 0 ? (
                <p className="text-sm text-muted-foreground">{v.params ? t("invocations.noParams") : t("invocations.removedHint")}</p>
              ) : (
                params.map(([name, value]) => <Parameter key={name} name={name} value={value} hidden={v.hidden?.[`params.${name}`]} about={action?.params?.properties?.[name]} known={v.approval?.scope?.[name]?.label} />)
              )}
            </Section>
            {(undecided || v.state === "approved") && <Decision invocation={v} target={target} />}
          </div>
        </div>
      </div>
    </>
  );

  function factsOf(): (Fact | false)[] {
    return [
      [t("invocations.machine"), <Machine key="machine" id={v.actor ?? ""} name={v.actor_name} hidden={v.hidden?.actor_name} />],
      [t("invocations.credential"), <span key="credential" className="font-mono text-[13px]">{v.credential}</span>],
      [t("invocations.action"), <span key="action"><span className="font-mono text-[13px]">{v.action}</span> · {t("invocations.version", { version: v.action_version })} · {label("effects", v.effect)}</span>],
      [t("grants.grantor"), <Person key="grantor" id={v.grantor} copy />],
      !!v.grant_id && [t("invocations.grant"), <Copyable key="grant" value={v.grant_id} />],
      [t("invocations.request"), <Copyable key="request" value={v.request_id} />],
      [t("invocations.asked"), <When key="asked" value={v.created_at} />],
      !!v.approval && [v.state === "approved" ? t("approval.usableUntil") : t("approval.until"), <When key="until" value={v.approval.expires_at} />],
      !!v.approval?.decided_by && [t("approval.decidedBy"), <span key="by" className="flex flex-wrap items-center gap-2"><Person id={v.approval.decided_by} /> <When value={v.approval.decided_at} /></span>],
      !!v.started_at && [t("invocations.started"), <When key="started" value={v.started_at} />],
      !!v.finished_at && [t("invocations.finished"), <When key="finished" value={v.finished_at} />],
      !!v.reason && [t("common.reason"), v.state === "denied" ? v.reason : label("reasons", v.reason)],
      !!v.status && [t("invocations.status"), String(v.status)],
      !!v.upstream_id && [t("invocations.upstream"), <Copyable key="upstream" value={v.upstream_id} />],
      !!v.review && [
        t("review.title"),
        <span key="review" className="flex flex-wrap items-center gap-2">
          {label("review.findings", v.review.finding)} · <span className="font-mono text-[13px]">{v.review.evidence_ref}</span> · <Person id={v.review.reviewer} /> <When value={v.review.reviewed_at} />
        </span>,
      ],
    ];
  }
}

// Parameter is one value of the call, whole, as the provider gets it.
function Parameter({ name, value, hidden, about, known }: { name: string; value: unknown; hidden?: Hidden; about?: Param; known?: string }) {
  const { t, i18n } = useTranslation();
  const label = useLabel();
  const text = typeof value === "string" ? value : JSON.stringify(value);
  const count = hiddenIn(text, hidden);
  const title = i18n.exists(`params.${name}`) ? label("params", name) : name;
  const characters = length(text);
  const rows = text.split("\n").length;
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-sm">
        <h3 className="font-medium" title={about?.description}>
          {title} <span className="font-mono text-xs font-normal text-muted-foreground">{name}</span>
          {known && <span className="font-normal text-muted-foreground"> · {known}</span>}
        </h3>
        <span className="text-xs text-muted-foreground tabular-nums">
          {t("text.characters", { count: characters })}
          {rows > 1 && ` · ${t("text.lines", { count: rows })}`}
          {count > 0 && <span className="font-medium text-warning"> · {t("text.hidden", { count })}</span>}
        </span>
      </div>
      <PlainText text={text} hidden={hidden} label={title} />
    </div>
  );
}
