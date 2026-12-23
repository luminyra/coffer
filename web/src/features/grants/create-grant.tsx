import { zodResolver } from "@hookform/resolvers/zod";
import { DatePicker } from "@luminyra/console/date-picker";
import { ErrorAlert } from "@luminyra/console/error-alert";
import { FormDialog } from "@luminyra/console/form-dialog";
import { FormField } from "@luminyra/console/form-field";
import { SelectDropdown } from "@luminyra/console/select-dropdown";
import { TagInput } from "@luminyra/console/tag-input";
import { Button } from "@luminyra/console/ui/button";
import { Input } from "@luminyra/console/ui/input";
import { Switch } from "@luminyra/console/ui/switch";
import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";

import { Note } from "@/components/note";
import { Name } from "@/components/plain-text";
import { scopeText } from "@/features/invocations/target";
import { useLabel } from "@/hooks/use-label";
import { useOnce } from "@/hooks/use-once";
import { api, type Grant } from "@/lib/api";
import { ahead, endOf } from "@/lib/days";
import { allCredentialsQuery, allGrantsQuery, providersQuery } from "@/lib/queries";

// A grant lasts this many days at most, names this many values to a
// parameter, and is offered for a month.
const longest = 90;
const values = 20;
const usual = 30;

const split = (text: string) => text.split(/[,\s]+/).filter(Boolean);

// CreateGrant lets a machine do one thing with one credential, in the places
// named and until a day.
export function CreateGrant() {
  const { t } = useTranslation();
  const label = useLabel();
  const once = useOnce();
  const [open, setOpen] = useState(false);
  const credentials = useQuery({ ...allCredentialsQuery, enabled: open });
  const providers = useQuery({ ...providersQuery, enabled: open });
  // What was granted before is offered again.
  const earlier = useQuery({ ...allGrantsQuery, enabled: open }).data ?? [];
  const actions = (providers.data ?? []).flatMap((p) => p.actions);
  const schema = z
    .object({
      subject: z.string().trim().regex(/^\S{1,200}$/, t("grants.subjectInvalid")),
      credential: z.string().min(1, t("forms.required")),
      action: z.string().min(1, t("forms.required")),
      scope: z.record(z.string(), z.string()),
      approval: z.boolean(),
      expires: z.string().refine((day) => {
        const end = Date.parse(endOf(day, longest) ?? "");
        return end > Date.now() && day <= ahead(longest);
      }, t("grants.expiresInvalid", { days: longest })),
    })
    .superRefine((v, ctx) => {
      for (const name of actions.find((a) => a.name === v.action)?.scope ?? []) {
        const all = split(v.scope[name] ?? "");
        if (all.length < 1 || all.length > values || all.some((x) => !/^(\d+|[^/\s]+\/[^/\s]+)$/.test(x))) ctx.addIssue({ code: "custom", path: ["scope", name], message: t("grants.scopeInvalid", { max: values }) });
      }
    });
  const blank = { subject: "", credential: "", action: "", scope: {} as Record<string, string>, approval: true, expires: ahead(usual) };
  const form = useForm({ resolver: zodResolver(schema), defaultValues: blank });
  const credential = credentials.data?.find((c) => c.id === form.watch("credential"));
  const action = actions.find((a) => a.name === form.watch("action"));
  const unattended = action?.effect === "write" && !form.watch("approval");
  const subject = form.watch("subject").trim();
  const known = [...new Map(earlier.map((g) => [g.subject, g])).values()].filter((g) => g.subject !== subject).slice(0, 5);
  return (
    <FormDialog
      form={form}
      trigger={
        <Button>
          <Plus data-icon="inline-start" />
          {t("grants.create")}
        </Button>
      }
      open={open}
      onOpenChange={(next) => {
        if (next) form.reset(blank);
        setOpen(next);
      }}
      onSubmit={(v) => {
        const scope = actions.find((a) => a.name === v.action)?.scope ?? [];
        const body = { subject: v.subject, credential_id: v.credential, action: v.action, constraints: Object.fromEntries(scope.map((name) => [name, split(v.scope[name] ?? "")])), approval: v.approval, expires_at: endOf(v.expires, longest) };
        return once.run((key) => api.post<Grant>("/v1/grants", body, key));
      }}
      title={t("grants.create")}
      description={t("grants.createHint")}
      submitLabel={unattended ? t("grants.createUnattended") : t("grants.create")}
      destructive={unattended}
      done={t("grants.created")}
    >
      <ErrorAlert error={credentials.error ?? providers.error} />
      <FormField control={form.control} name="subject" label={t("grants.subject")} description={t("grants.subjectHint")}>
        {(field) => (
          <>
            <Input {...field} className="font-mono" autoComplete="off" spellCheck={false} />
            {known.length > 0 && (
              <div className="flex flex-col items-start gap-1">
                <span className="text-xs text-muted-foreground">{t("grants.known")}</span>
                {known.map((g) => (
                  <Button key={g.subject} type="button" size="sm" variant="quiet" className="h-auto max-w-full min-w-0 shrink flex-wrap justify-start gap-x-2 py-1 text-left whitespace-normal" onClick={() => form.setValue("subject", g.subject, { shouldValidate: true })}>
                    {g.subject_name && <Name hidden={g.hidden?.subject_name}>{g.subject_name}</Name>}
                    <span className="font-mono text-xs [overflow-wrap:anywhere]">{g.subject}</span>
                  </Button>
                ))}
              </div>
            )}
          </>
        )}
      </FormField>
      <FormField control={form.control} name="credential" label={t("invocations.credential")} description={credentials.data && !credentials.data.some((c) => c.active) && t("grants.noCredential")}>
        {({ id, value, onChange, "aria-invalid": invalid }) => (
          <SelectDropdown
            id={id}
            value={value}
            aria-invalid={invalid}
            placeholder={t("grants.pickCredential")}
            items={(credentials.data ?? []).filter((c) => c.active).map((c) => ({ value: c.id, label: c.name, detail: c.provider }))}
            onChange={(picked) => {
              onChange(picked);
              // An action is one of the credential's provider.
              if (action && credentials.data?.find((c) => c.id === picked)?.provider !== action.provider) form.setValue("action", "");
            }}
          />
        )}
      </FormField>
      <FormField control={form.control} name="action" label={t("invocations.action")}>
        {({ id, value, onChange, "aria-invalid": invalid }) => (
          <SelectDropdown
            id={id}
            value={value}
            aria-invalid={invalid}
            placeholder={t("grants.pickAction")}
            disabled={!credential}
            items={actions.filter((a) => a.provider === credential?.provider).map((a) => ({ value: a.name, label: label("actions", a.name), detail: label("effects", a.effect) }))}
            onChange={(name) => {
              onChange(name);
              form.setValue("approval", actions.find((a) => a.name === name)?.effect === "write");
            }}
          />
        )}
      </FormField>
      {action?.scope.map((name) => (
        <FormField key={name} control={form.control} name={`scope.${name}`} label={label("params", name)} description={t("grants.scopeHint")}>
          {({ id, value, onChange, "aria-invalid": invalid }) => (
            <TagInput id={id} onChange={onChange} aria-invalid={invalid} mono value={value ?? ""} placeholder="owner/name" suggestions={[...new Set(earlier.flatMap((g) => (g.constraints[name] ?? []).map(scopeText)))].map((v) => ({ value: v }))} />
          )}
        </FormField>
      ))}
      {action && (
        <FormField control={form.control} name="approval" label={t("grants.approval")} description={t("grants.approvalHint")}>
          {({ id, value, onChange }) => <Switch id={id} checked={value} onCheckedChange={onChange} />}
        </FormField>
      )}
      {unattended && (
        <Note alarm title={t("grants.unattendedTitle")}>
          {t("grants.unattended")}
        </Note>
      )}
      <FormField control={form.control} name="expires" label={t("grants.until")} description={t("grants.untilHint", { days: longest })}>
        {(field) => <DatePicker {...field} min={ahead(0)} max={ahead(longest)} />}
      </FormField>
    </FormDialog>
  );
}
