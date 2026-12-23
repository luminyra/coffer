import { UserMenu } from "@luminyra/console/user-menu";
import { useTranslation } from "react-i18next";

import { useSession } from "@/context/session";

// NavUser is the header's user menu: who is signed in, and at which ward.
export function NavUser() {
  const { t } = useTranslation();
  const { me, config, signOut } = useSession();
  return <UserMenu who={{ name: me.name || me.id, line: new URL(config.issuer).host, details: [t("roles.manager")] }} onSignOut={signOut} />;
}
