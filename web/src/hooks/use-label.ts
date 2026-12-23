import { useTranslation } from "react-i18next";

// useLabel names one of coffer's own words, such as an invocation's state, in
// the console's language: label("states", "waiting"). A word the console does
// not know, as from a newer coffer, is shown as it is.
export function useLabel(): (group: string, word: string | undefined) => string {
  const { t, i18n } = useTranslation();
  return (group, word) => {
    if (!word) return "—";
    // The names of actions have dots, which the locales nest by.
    const key = `${group}.${word.replaceAll(".", "_")}`;
    return i18n.exists(key) ? t(key as "common.cancel") : word;
  };
}
