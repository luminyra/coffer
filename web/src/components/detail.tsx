import { ErrorAlert } from "@luminyra/console/error-alert";
import { PageHeader } from "@luminyra/console/page-header";
import { Skeleton } from "@luminyra/console/ui/skeleton";
import type { UseQueryResult } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { ApiError } from "@/lib/api";

// Detail is a page of one thing: placeholders while it loads, and what
// went wrong when it cannot be shown. A thing that was shown stays while a
// later look at it fails.
export function Detail<T>({ query, title, children }: { query: UseQueryResult<T>; title: string; children: (data: T) => ReactNode }) {
  const { t } = useTranslation();
  if (query.data !== undefined) {
    return (
      <>
        <ErrorAlert error={query.error} className="mb-4" />
        {children(query.data)}
      </>
    );
  }
  if (query.error) {
    // A link may be to something of another organization, of which coffer
    // says no more than that it is not there.
    const missing = query.error instanceof ApiError && (query.error.status === 404 || query.error.status === 400);
    return (
      <>
        <PageHeader title={title} />
        <ErrorAlert error={missing ? t("common.notHere") : query.error} />
      </>
    );
  }
  return (
    <>
      <PageHeader title={title} />
      <div className="flex flex-col gap-5" role="status" aria-label={t("common.loading")}>
        <Skeleton className="h-52 w-full rounded-xl" />
        <Skeleton className="h-72 w-full rounded-xl" />
      </div>
    </>
  );
}
