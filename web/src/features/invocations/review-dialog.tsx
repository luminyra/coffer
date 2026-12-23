import { zodResolver } from "@hookform/resolvers/zod";
import { FormDialog } from "@luminyra/console/form-dialog";
import { FormField } from "@luminyra/console/form-field";
import { SelectDropdown } from "@luminyra/console/select-dropdown";
import { Button } from "@luminyra/console/ui/button";
import { Input } from "@luminyra/console/ui/input";
import { SearchCheck } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";

import { api, enc, type Invocation } from "@/lib/api";

// ReviewDialog records what a manager found at the provider about a write
// whose outcome coffer does not know. It sends nothing to the provider.
export function ReviewDialog({ invocation: v }: { invocation: Invocation }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const schema = z.object({ finding: z.enum(["observed", "absent"], t("forms.required")), evidence_ref: z.string().trim().regex(/^[a-zA-Z0-9_-]{1,100}$/, t("review.evidenceInvalid")) });
  const blank = { finding: "" as "observed", evidence_ref: "" };
  const form = useForm({ resolver: zodResolver(schema), defaultValues: blank });
  return (
    <FormDialog
      form={form}
      trigger={
        <Button>
          <SearchCheck data-icon="inline-start" />
          {t("review.start")}
        </Button>
      }
      open={open}
      onOpenChange={(next) => {
        if (next) form.reset(blank);
        setOpen(next);
      }}
      onSubmit={(values) => api.post(`/v1/invocations/${enc(v.id)}/resolve`, values)}
      title={t("review.title")}
      description={t("review.hint")}
      submitLabel={t("review.submit")}
      done={t("review.done")}
    >
      <FormField control={form.control} name="finding" label={t("review.finding")}>
        {({ id, value, onChange, "aria-invalid": invalid }) => <SelectDropdown id={id} value={value} onChange={onChange} aria-invalid={invalid} placeholder={t("review.pick")} items={(["observed", "absent"] as const).map((f) => ({ value: f, label: t(`review.findings.${f}`) }))} />}
      </FormField>
      <FormField control={form.control} name="evidence_ref" label={t("review.evidence")} description={t("review.evidenceHint")}>
        {(field) => <Input {...field} autoComplete="off" spellCheck={false} />}
      </FormField>
    </FormDialog>
  );
}
