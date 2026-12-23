import { ConfirmDialog } from "@luminyra/console/confirm-dialog";
import { DataTable } from "@luminyra/console/data-table/data-table";
import { Copyable, Facts } from "@luminyra/console/facts";
import { columns } from "@luminyra/console/lib/table";
import { useAction } from "@luminyra/console/lib/use-action";
import { PageHeader } from "@luminyra/console/page-header";
import { Section } from "@luminyra/console/section";
import { Button } from "@luminyra/console/ui/button";
import { Spinner } from "@luminyra/console/ui/spinner";
import { When } from "@luminyra/console/when";
import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { Ban, PlugZap, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { narrowHidden, pinned } from "@/components/cells";
import { Detail } from "@/components/detail";
import { Note } from "@/components/note";
import { Person } from "@/components/person";
import { State } from "@/components/state";
import { RotateDialog } from "@/features/credentials/secret-dialog";
import { stateOf } from "@/features/credentials/state";
import { useLabel } from "@/hooks/use-label";
import { api, type Credential, type CredentialVersion, enc, type TestResult } from "@/lib/api";
import { soon } from "@/lib/days";
import { credentialQuery } from "@/lib/queries";
import { qk } from "@/lib/query-keys";

const route = getRouteApi("/credentials/$credential");

// CredentialDetail shows a credential and the versions of its secret, and
// changes which of them is used. No secret is shown: coffer returns none.
export function CredentialDetail() {
  const { t } = useTranslation();
  const { credential: id } = route.useParams();
  const q = useQuery(credentialQuery(id));
  return (
    <Detail query={q} title={t("credentials.one")}>
      {(c) => (
        <>
          <PageHeader
            title={c.name}
            badges={<State group="credentials.states" state={stateOf(c)} />}
            actions={
              c.active && (
                <>
                  <TestButton credential={c} />
                  <RotateDialog
                    credential={c}
                    trigger={
                      <Button variant="outline">
                        <RefreshCw data-icon="inline-start" />
                        {t("credentials.rotate")}
                      </Button>
                    }
                  />
                  <ConfirmDialog
                    trigger={
                      <Button variant="outline">
                        <Ban data-icon="inline-start" />
                        {t("credentials.disable")}
                      </Button>
                    }
                    title={t("credentials.disableTitle", { name: c.name })}
                    description={t("credentials.disableHint")}
                    confirmLabel={t("credentials.disable")}
                    done={t("credentials.disabled")}
                    onConfirm={() => api.post(`/v1/credentials/${enc(c.id)}/disable`)}
                  />
                </>
              )
            }
          />
          <div className="flex flex-col gap-5">
            {!c.active && <Note>{t("credentials.disabledHint")}</Note>}
            {c.active && soon(c.expires_at, 0) && <Note alarm>{t("credentials.expiredHint")}</Note>}
            <Section title={t("common.details")}>
              <Facts
                items={[
                  [t("credentials.provider"), c.provider],
                  [t("credentials.version"), String(c.version)],
                  [t("common.expires"), c.expires_at ? <When key="expires" value={c.expires_at} /> : t("credentials.noExpiry")],
                  [t("credentials.lastUsed"), c.last_used_at ? <When key="used" value={c.last_used_at} /> : t("credentials.neverUsed")],
                  [t("common.created"), <span key="created" className="flex flex-wrap items-center gap-2"><When value={c.created_at} /> · <Person id={c.created_by} /></span>],
                  [t("common.id"), <Copyable key="id" value={c.id} />],
                  [
                    t("credentials.related"),
                    <span key="related" className="flex flex-wrap gap-x-4 gap-y-1">
                      <Link to="/grants" search={{ credential: c.id }} className="text-link underline underline-offset-4">{t("nav.pages.grants")}</Link>
                      <Link to="/invocations" search={{ credential: c.id }} className="text-link underline underline-offset-4">{t("nav.pages.invocations")}</Link>
                    </span>,
                  ],
                ]}
              />
            </Section>
            <Section flush title={t("credentials.versions")} description={t("credentials.versionsHint")}>
              <Versions credential={c} />
            </Section>
          </div>
        </>
      )}
    </Detail>
  );
}

// TestButton asks the provider whether it accepts a version of the secret,
// the one in use unless named.
function TestButton({ credential: c, version, small }: { credential: Credential; version?: number; small?: boolean }) {
  const { t } = useTranslation();
  const label = useLabel();
  const test = useAction({
    mutationFn: () => api.post<TestResult>(`/v1/credentials/${enc(c.id)}/test`, version ? { version } : {}),
    meta: { invalidates: [qk.credential(c.id)] },
    onSuccess: (r) => (r.ok ? toast.success(t("credentials.accepted", { provider: c.provider })) : toast.error(t("credentials.refused", { reason: label("reasons", r.reason) }))),
  });
  return (
    <Button variant="outline" size={small ? "sm" : "default"} disabled={test.isPending} aria-label={version ? t("credentials.testVersion", { version }) : undefined} onClick={() => test.mutate()}>
      {test.isPending ? <Spinner data-icon="inline-start" /> : !small && <PlugZap data-icon="inline-start" />}
      {t("credentials.test")}
    </Button>
  );
}

// versionState is a word for what a version is good for.
function versionState(c: Credential, v: CredentialVersion): string {
  if (v.destroyed_at) return "destroyed";
  if (v.version === c.version) return c.active ? "active" : "unused";
  return v.version > c.version && c.active ? "ready" : "unused";
}

function Versions({ credential: c }: { credential: Credential }) {
  const { t } = useTranslation();
  const col = columns<CredentialVersion>();
  const cols = col.columns([
    col.display({ id: "version", header: t("credentials.versionNumber"), cell: ({ row }) => <span className="font-medium tabular-nums">{row.original.version}</span> }),
    col.display({ id: "state", header: t("common.state"), cell: ({ row }) => <State group="credentials.versionStates" state={versionState(c, row.original)} /> }),
    col.display({ id: "created", header: t("common.created"), meta: { className: narrowHidden }, cell: ({ row }) => <When value={row.original.created_at} /> }),
    col.display({ id: "expires", header: t("common.expires"), cell: ({ row: { original: v } }) => (v.expires_at ? <When value={v.expires_at} /> : <span className="text-muted-foreground">{t("credentials.noExpiry")}</span>) }),
    col.display({
      id: "actions",
      header: () => <span className="sr-only">{t("common.actions")}</span>,
      meta: { align: "right", wide: true, className: pinned },
      cell: ({ row: { original: v } }) => {
        const state = versionState(c, v);
        const post = (path: string, body?: object) => () => api.post(`/v1/credentials/${enc(c.id)}/${path}`, body);
        return (
          <span className="flex items-center gap-2 max-sm:flex-wrap sm:justify-end">
            {state === "ready" && (
              <>
                <TestButton credential={c} version={v.version} small />
                <ConfirmDialog
                  trigger={<Button size="sm" aria-label={t("credentials.activateVersion", { version: v.version })}>{t("credentials.activate")}</Button>}
                  tone="default"
                  title={t("credentials.activateTitle", { version: v.version })}
                  description={t("credentials.activateHint", { version: c.version })}
                  confirmLabel={t("credentials.activate")}
                  done={t("credentials.activated")}
                  onConfirm={post("activate", { expected_version: c.version, candidate: v.version })}
                />
              </>
            )}
            {(state === "ready" || state === "unused") && (
              <ConfirmDialog
                trigger={<Button size="sm" variant="quietDanger" aria-label={t("credentials.destroyVersion", { version: v.version })}>{t("credentials.destroy")}</Button>}
                title={t("credentials.destroyTitle", { version: v.version })}
                description={t("credentials.destroyHint")}
                confirmLabel={t("credentials.destroy")}
                done={t("credentials.destroyed")}
                onConfirm={post(`versions/${v.version}/destroy`)}
              />
            )}
          </span>
        );
      },
    }),
  ]);
  return <DataTable columns={cols} rowId={(v) => String(v.version)} data={c.versions ?? []} />;
}
