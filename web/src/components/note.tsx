import { Alert, AlertDescription, AlertTitle } from "@luminyra/console/ui/alert";
import { Info, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";

// Note says what to keep in mind, before a decision: with alarm, what may go
// wrong.
export function Note({ title, children, alarm, className }: { title?: string; children: ReactNode; alarm?: boolean; className?: string }) {
  return (
    <Alert role={alarm ? "alert" : "note"} className={className}>
      {alarm ? <TriangleAlert /> : <Info />}
      {title && <AlertTitle>{title}</AlertTitle>}
      <AlertDescription className="text-pretty">{children}</AlertDescription>
    </Alert>
  );
}
