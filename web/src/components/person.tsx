import { Copyable } from "@luminyra/console/facts";
import { useTranslation } from "react-i18next";

import { Id } from "@/components/cells";
import { Name } from "@/components/plain-text";
import { useSession } from "@/context/session";
import type { Hidden } from "@/lib/marks";

// Person is a manager, whom coffer knows by their ID alone.
export function Person({ id, copy }: { id: string | undefined; copy?: boolean }) {
  const { t } = useTranslation();
  const { me } = useSession();
  if (!id) return <span className="text-muted-foreground">—</span>;
  if (id === me.id) return <span title={id}>{t("common.you")}</span>;
  return copy ? <Copyable value={id} /> : <Id>{id}</Id>;
}

// Machine is who calls: the name it gives, and the ID that tells it apart,
// which a table shortens.
export function Machine({ id, name, hidden, short }: { id: string; name?: string; hidden?: Hidden; short?: boolean }) {
  return (
    <span className="flex min-w-0 flex-col leading-snug">
      {name && (
        <span className="font-medium">
          <Name hidden={hidden}>{name}</Name>
        </span>
      )}
      <span className="text-muted-foreground">{short ? <Id>{id}</Id> : <span className="font-mono text-xs [overflow-wrap:anywhere]">{id}</span>}</span>
    </span>
  );
}
