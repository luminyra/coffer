import { Sidebar, switcherTrigger } from "@luminyra/console/sidebar";
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from "@luminyra/console/ui/dropdown-menu";
import { useSidebar } from "@luminyra/console/ui/sidebar";
import { useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { useLocation } from "@tanstack/react-router";
import { Building2, Check, ChevronsUpDown, UserRound } from "lucide-react";
import { useTranslation } from "react-i18next";

import { nav, within } from "@/components/layout/nav";
import { useSession } from "@/context/session";
import { approvalsQuery, organizationsQuery, pageSize } from "@/lib/queries";
import { switches } from "@/lib/ward";

// OrganizationSwitcher picks whose credentials the pages are about: an
// organization's, or one's own.
function OrganizationSwitcher() {
  const { t } = useTranslation();
  const { me, switchTo } = useSession();
  const { setOpenMobile } = useSidebar();
  const organizations = useQuery(organizationsQuery).data ?? [];
  const change = useMutation({
    mutationKey: ["me", "organization"],
    meta: { invalidates: false },
    mutationFn: async (id: string) => {
      setOpenMobile(false);
      await switchTo(id);
    },
  });
  const current = me.organization_id ?? "";
  const nameOf = (id: string) => (id ? (organizations.find((o) => o.id === id)?.name ?? id) : t("nav.personal"));
  const all = [...organizations.map((o) => o.id), ""];
  if (current && !all.includes(current)) all.unshift(current);
  return (
    <div className="px-4 pb-2 group-data-[collapsible=icon]:px-0">
      <DropdownMenu>
        <DropdownMenuTrigger aria-label={t("nav.switchOrganization", { name: nameOf(current) })} disabled={change.isPending} className={switcherTrigger}>
          {current ? <Building2 className="size-4.5 shrink-0" aria-hidden="true" /> : <UserRound className="size-4.5 shrink-0" aria-hidden="true" />}
          <span className="min-w-0 flex-1 truncate font-medium group-data-[collapsible=icon]:hidden">{nameOf(current)}</span>
          <ChevronsUpDown className="size-4 shrink-0 text-sidebar-muted group-data-[collapsible=icon]:hidden" aria-hidden="true" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="max-h-96 min-w-56">
          <DropdownMenuGroup>
            <DropdownMenuLabel>{t("nav.organizations")}</DropdownMenuLabel>
            {all.map((id) => (
              <DropdownMenuItem key={id} onClick={() => id !== current && change.mutate(id)}>
                {id ? <Building2 /> : <UserRound />}
                <span className="truncate">{nameOf(id)}</span>
                {id === current && <Check className="ml-auto" />}
              </DropdownMenuItem>
            ))}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}

export function AppSidebar() {
  const { t } = useTranslation();
  const pathname = useLocation({ select: (l) => l.pathname });
  // The list of the first page is read again by itself, which keeps the
  // count right on every page.
  const waiting = useInfiniteQuery(approvalsQuery).data?.pages.flatMap((p) => p.items).length ?? 0;
  const groups = nav.map((group) => ({
    items: group.items.map((item) => ({
      to: item.to,
      label: t(`nav.pages.${item.label}`),
      icon: item.icon,
      active: within(pathname, item),
      ...(item.label === "approvals" && { count: waiting, countLabel: waiting >= pageSize ? t("nav.waitingMore", { count: waiting }) : t("nav.waiting", { count: waiting }) }),
    })),
  }));
  return <Sidebar tagline={t("nav.tagline")} head={switches() && <OrganizationSwitcher />} groups={groups} />;
}
