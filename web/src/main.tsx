import "@/zod";
import { renderConsole } from "@luminyra/console/console";
import { type ConsoleMutationMeta, createQueryClient } from "@luminyra/console/lib/query";
import { startTheme } from "@luminyra/console/theme-provider";

import { productArt } from "./product-art";
import { App, expireSession } from "@/app";
import { ready } from "@/i18n";
import { answered } from "@/lib/idempotency";
import "sonner/dist/styles.css";
import "@/styles.css";

declare module "@tanstack/react-query" {
  interface Register {
    mutationMeta: ConsoleMutationMeta;
  }
}

startTheme("coffer");
// Whether a change was made is unknown when the way to coffer or coffer
// itself failed, and a refusal may say that something changed meanwhile: the
// pages behind a form then show what is there.
const queryClient = createQueryClient({ onExpired: expireSession, changedAnyway: (error) => !answered(error) || (error as { status?: number }).status === 409 });
// A form's values, which may hold a secret, are dropped as it closes.
queryClient.setDefaultOptions({ ...queryClient.getDefaultOptions(), mutations: { gcTime: 0 } });

// The active language is loaded before the first render, so no raw keys
// show while its chunk arrives.
await ready;
renderConsole(<App />, { product: { name: "coffer", ...productArt }, queryClient });
