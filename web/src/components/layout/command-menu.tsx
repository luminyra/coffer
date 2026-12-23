import { CommandPalette, PaletteGroup, PaletteRow } from "@luminyra/console/command-palette";
import type { CommandMenuProps } from "@luminyra/console/shell";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { History, KeyRound } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { nav } from "@/components/layout/nav";
import { useSession } from "@/context/session";
import { allCredentialsQuery } from "@/lib/queries";

const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

// CommandMenu jumps to any page or credential, opens an invocation by its
// ID, and changes the console's preferences, from the keyboard.
export default function CommandMenu({ open, onOpenChange }: CommandMenuProps) {
  const { t } = useTranslation();
  const { signOut } = useSession();
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const credentials = useQuery({ ...allCredentialsQuery, enabled: open }).data ?? [];
  const typed = query.trim();
  return (
    <CommandPalette open={open} onOpenChange={onOpenChange} query={query} onQueryChange={setQuery} placeholder={t("finder.what")} onSignOut={signOut}>
      <PaletteGroup heading={t("finder.pages")}>
        {nav.flatMap((g) => g.items.map((item) => (
          <PaletteRow key={item.to} value={`page ${item.to}`} keywords={[t(`nav.pages.${item.label}`), item.label]} icon={item.icon} title={t(`nav.pages.${item.label}`)} opens={{ path: item.to }} />
        )))}
      </PaletteGroup>
      {typed && credentials.length > 0 && (
        <PaletteGroup heading={t("nav.pages.credentials")}>
          {credentials.map((c) => (
            <PaletteRow key={c.id} value={`credential ${c.id}`} keywords={[c.name, c.provider]} icon={KeyRound} title={c.name} sub={c.provider} runs={() => navigate({ to: "/credentials/$credential", params: { credential: c.id } })} />
          ))}
        </PaletteGroup>
      )}
      {uuid.test(typed) && (
        <PaletteGroup heading={t("nav.pages.invocations")}>
          <PaletteRow value={`invocation ${typed}`} keywords={[typed]} icon={History} title={t("finder.invocation")} sub={typed} runs={() => navigate({ to: "/invocations/$invocation", params: { invocation: typed.toLowerCase() } })} />
        </PaletteGroup>
      )}
    </CommandPalette>
  );
}
