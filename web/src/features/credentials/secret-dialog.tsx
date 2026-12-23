import { zodResolver } from "@hookform/resolvers/zod";
import { DatePicker } from "@luminyra/console/date-picker";
import { FormDialog } from "@luminyra/console/form-dialog";
import { FormField } from "@luminyra/console/form-field";
import { SelectDropdown } from "@luminyra/console/select-dropdown";
import { Input } from "@luminyra/console/ui/input";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { type ReactElement, useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";

import { Note } from "@/components/note";
import { SecretInput } from "@/components/secret-input";
import { useOnce } from "@/hooks/use-once";
import { api, type Credential, enc } from "@/lib/api";
import { ahead, endOf } from "@/lib/days";
import { providersQuery } from "@/lib/queries";

// take takes the secret out of a form's values, which are kept for as long as
// the form's dialog is on the page.
function take(values: { secret: string }): string {
  const { secret } = values;
  values.secret = "";
  return secret;
}

// useSecretSchema checks what every secret comes with. Its messages never
// repeat what was typed.
function useSecretSchema() {
  const { t } = useTranslation();
  return z.object({
    secret: z.string().trim().regex(/^[\x21-\x7e]{16,8192}$/, t("credentials.secretInvalid")),
    expires: z.string().refine((day) => !day || Date.parse(endOf(day) ?? "") > Date.now(), t("credentials.expiresPast")),
  });
}

// RegisterDialog stores a new credential, and leads to its page.
export function RegisterDialog({ trigger }: { trigger: ReactElement }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const once = useOnce();
  const [open, setOpen] = useState(false);
  const providers = useQuery({ ...providersQuery, enabled: open }).data ?? [];
  const schema = useSecretSchema().extend({ name: z.string().trim().regex(/^[a-z0-9][a-z0-9-]{0,62}$/, t("credentials.nameInvalid")), provider: z.string().min(1, t("forms.required")) });
  const blank = { name: "", provider: "github", secret: "", expires: "" };
  const form = useForm({ resolver: zodResolver(schema), defaultValues: blank });
  const provider = providers.find((p) => p.name === form.watch("provider"));
  return (
    <FormDialog
      form={form}
      trigger={trigger}
      open={open}
      onOpenChange={(next) => {
        form.reset(blank);
        setOpen(next);
      }}
      onSubmit={async (values) => {
        const secret = take(values);
        const made = await once.run((key) => api.post<Credential>("/v1/credentials", { name: values.name, provider: values.provider, kind: "token", secret, expires_at: endOf(values.expires) }, key));
        void navigate({ to: "/credentials/$credential", params: { credential: made.id } });
      }}
      title={t("credentials.register")}
      description={t("credentials.registerHint")}
      submitLabel={t("credentials.register")}
      done={t("credentials.registered")}
    >
      <FormField control={form.control} name="name" label={t("common.name")} description={t("credentials.nameHint")}>
        {(field) => <Input {...field} autoComplete="off" spellCheck={false} />}
      </FormField>
      <FormField control={form.control} name="provider" label={t("credentials.provider")} description={provider && t("credentials.sentTo", { origin: provider.origin })}>
        {({ id, value, onChange, "aria-invalid": invalid }) => <SelectDropdown id={id} value={value} onChange={onChange} aria-invalid={invalid} items={providers.map((p) => ({ value: p.name, label: p.title }))} />}
      </FormField>
      <FormField control={form.control} name="secret" label={t("credentials.secret")} description={t("credentials.secretHint")}>
        {(field) => <SecretInput {...field} />}
      </FormField>
      <FormField control={form.control} name="expires" label={t("credentials.expires")} description={t("credentials.expiresHint")}>
        {(field) => <DatePicker {...field} min={ahead(0)} clearable />}
      </FormField>
    </FormDialog>
  );
}

// RotateDialog stores a new version of a credential's secret. It is used
// only once it is activated.
export function RotateDialog({ credential: c, trigger }: { credential: Credential; trigger: ReactElement }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const blank = { secret: "", expires: "" };
  const form = useForm({ resolver: zodResolver(useSecretSchema()), defaultValues: blank });
  return (
    <FormDialog
      form={form}
      trigger={trigger}
      open={open}
      onOpenChange={(next) => {
        form.reset(blank);
        setOpen(next);
      }}
      onSubmit={(values) => api.post(`/v1/credentials/${enc(c.id)}/versions`, { expected_version: c.version, secret: take(values), expires_at: endOf(values.expires) })}
      title={t("credentials.rotateTitle", { name: c.name })}
      description={t("credentials.rotateHint")}
      submitLabel={t("credentials.rotateSubmit")}
      done={t("credentials.rotated")}
    >
      <FormField control={form.control} name="secret" label={t("credentials.secret")} description={t("credentials.secretHint")}>
        {(field) => <SecretInput {...field} />}
      </FormField>
      <FormField control={form.control} name="expires" label={t("credentials.expires")} description={t("credentials.expiresHint")}>
        {(field) => <DatePicker {...field} min={ahead(0)} clearable />}
      </FormField>
      <Note>{t("credentials.rotateNote")}</Note>
    </FormDialog>
  );
}
