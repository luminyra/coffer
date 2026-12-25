import type { Product } from "@luminyra/console/console";
import { type ConsoleMutationMeta, createQueryClient } from "@luminyra/console/lib/query";

import { answered } from "@/lib/idempotency";
import { productArt } from "@/product-art";

declare module "@tanstack/react-query" {
  interface Register {
    mutationMeta: ConsoleMutationMeta;
  }
}

// What this console has of its own, whether it stands alone (main.tsx) or in
// another page (embed.tsx).

export const product: Product = { name: "coffer", ...productArt };

// Whether a change was made is unknown when the way to coffer or coffer
// itself failed, and a refusal may say that something changed meanwhile: the
// pages behind a form then show what is there.
export function queryClient(onExpired: () => void) {
  const client = createQueryClient({ onExpired, changedAnyway: (error) => !answered(error) || (error as { status?: number }).status === 409 });
  // A form's values, which may hold a secret, are dropped as it closes.
  client.setDefaultOptions({ ...client.getDefaultOptions(), mutations: { gcTime: 0 } });
  return client;
}
