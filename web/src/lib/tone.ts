// tone is the color a word of coffer's reads in, beside its name. Invocations,
// credentials, grants and audit events share their words, and each word one
// tone.
export type Tone = "ok" | "warn" | "bad" | "off" | "info";

const words: Record<string, Tone> = {
  success: "ok",
  active: "ok",
  live: "ok",
  approved: "info",
  pending: "info",
  waiting: "warn",
  expiring: "warn",
  unknown: "bad",
  failed: "bad",
  expired: "bad",
  denied: "off",
  disabled: "off",
  revoked: "off",
  ended: "off",
};

export function toneOf(word: string | undefined): Tone {
  return (word && Object.hasOwn(words, word) && words[word]) || "off";
}
