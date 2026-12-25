import { CircleDot, Code, GitPullRequest, type LucideIcon, MessageSquare, Play, Zap } from "lucide-react";

// The icon of an action goes by what it is about, which its name says:
// github.issues.comment. One that the console does not know has a plain one.
const icons: [RegExp, LucideIcon][] = [
  [/comment/, MessageSquare],
  [/issue/, CircleDot],
  [/pull/, GitPullRequest],
  [/(workflow|run)/, Play],
  [/(content|file|repo)/, Code],
];

export function actionIcon(action: string): LucideIcon {
  return icons.find(([of]) => of.test(action))?.[1] ?? Zap;
}
