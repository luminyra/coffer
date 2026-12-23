import { ConfirmDialog } from "@luminyra/console/confirm-dialog";
import { Facts } from "@luminyra/console/facts";
import { Section } from "@luminyra/console/section";
import { Button } from "@luminyra/console/ui/button";
import { Field, FieldDescription, FieldError, FieldLabel } from "@luminyra/console/ui/field";
import { Input } from "@luminyra/console/ui/input";
import { Ban, Check } from "lucide-react";
import { useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { Note } from "@/components/note";
import { Machine } from "@/components/person";
import { useLabel } from "@/hooks/use-label";
import { api, enc, type Invocation } from "@/lib/api";

// oneLine is what coffer takes as a reason: the caller reads it.
const oneLine = (text: string) => !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(text) && new TextEncoder().encode(text).length <= 500;

// Decision approves or denies, under the content it is about. An approval is
// for the digest of what was on the page: when the invocation no longer has
// it, whoever decides looks again first.
export function Decision({ invocation: v, target }: { invocation: Invocation; target: string }) {
  const { t } = useTranslation();
  const label = useLabel();
  const digest = v.approval?.digest;
  const [seen, setSeen] = useState(digest);
  const latest = useRef(digest);
  latest.current = digest;
  const [reason, setReason] = useState("");
  const id = useId();
  const changed = digest !== seen;
  const late = !v.approval || Date.parse(v.approval.expires_at) <= Date.now();
  const waiting = v.state === "waiting";
  const invalid = !oneLine(reason.trim());
  // Nobody approves what cannot be shown to them.
  const blind = !v.params;

  const approve = () => {
    if (!seen || latest.current !== seen) throw new Error(t("approval.changed"));
    return api.post<Invocation>(`/v1/approvals/${enc(v.id)}/approve`, { digest: seen });
  };
  const deny = () => {
    if (invalid) throw new Error(t("approval.reasonInvalid"));
    return api.post<Invocation>(`/v1/approvals/${enc(v.id)}/deny`, { reason: reason.trim() });
  };
  const summary = (
    <Facts
      items={[
        [t("invocations.machine"), <Machine key="machine" id={v.actor ?? ""} name={v.actor_name} hidden={v.hidden?.actor_name} />],
        [t("invocations.action"), `${label("actions", v.action)} ${target}`],
        [t("invocations.credential"), <span key="credential" className="font-mono text-[13px]">{v.credential}</span>],
      ]}
    />
  );
  return (
    <Section title={waiting ? t("approval.decide") : t("approval.approved")} description={waiting ? t("approval.decideHint") : t("approval.approvedHint")}>
      {waiting && v.effect === "write" && <Note>{t("approval.published")}</Note>}
      {waiting && late && <Note alarm>{t("approval.late")}</Note>}
      {waiting && blind && <Note alarm>{t("approval.blind")}</Note>}
      {waiting && changed && (
        <Note alarm title={t("approval.changed")}>
          <p>{t("approval.changedHint")}</p>
          <Button size="sm" variant="outline" className="mt-2" onClick={() => setSeen(digest)}>
            {t("approval.looked")}
          </Button>
        </Note>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {waiting && (
          <ConfirmDialog
            trigger={
              <Button disabled={changed || late || blind}>
                <Check data-icon="inline-start" />
                {t("approval.approve")}
              </Button>
            }
            tone="default"
            title={t("approval.approveTitle")}
            description={t("approval.approveHint")}
            confirmLabel={t("approval.approve")}
            done={t("approval.approveDone")}
            onConfirm={async () => approve()}
          >
            {summary}
          </ConfirmDialog>
        )}
        <ConfirmDialog
          trigger={
            <Button variant="outline">
              <Ban data-icon="inline-start" />
              {waiting ? t("approval.deny") : t("approval.withdraw")}
            </Button>
          }
          title={waiting ? t("approval.denyTitle") : t("approval.withdrawTitle")}
          description={t("approval.denyHint")}
          confirmLabel={waiting ? t("approval.deny") : t("approval.withdraw")}
          done={t("approval.denyDone")}
          onConfirm={async () => deny()}
          onOpenChange={(open) => open && setReason("")}
        >
          {summary}
          <Field data-invalid={invalid} className="p-1">
            <FieldLabel htmlFor={id}>{t("approval.reason")}</FieldLabel>
            <Input id={id} value={reason} aria-invalid={invalid} autoComplete="off" onChange={(e) => setReason(e.target.value)} />
            <FieldDescription>{t("approval.reasonHint")}</FieldDescription>
            {invalid && <FieldError>{t("approval.reasonInvalid")}</FieldError>}
          </Field>
        </ConfirmDialog>
      </div>
    </Section>
  );
}
