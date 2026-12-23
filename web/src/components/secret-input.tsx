import { Input } from "@luminyra/console/ui/input";
import { type ComponentProps, useLayoutEffect, useRef } from "react";

// A text field that shows dots. As it is no password field, browsers and
// password managers neither fill it nor offer to save what is in it.
const masks = CSS.supports("-webkit-text-security", "disc");

// SecretInput takes a secret, which is written and never shown. It is left to
// the browser rather than controlled: React would copy each value into the
// page's markup. The form keeps hold of the field after it has left the page,
// so it is emptied as it leaves.
export function SecretInput({ ref, ...props }: Omit<ComponentProps<typeof Input>, "type">) {
  const own = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => {
    const field = own.current;
    return () => {
      if (field) field.value = "";
    };
  }, []);
  return (
    <Input
      {...props}
      ref={(field: HTMLInputElement | null) => {
        own.current = field;
        if (typeof ref === "function") ref(field);
        else if (ref) ref.current = field;
      }}
      value={undefined}
      defaultValue=""
      type={masks ? "text" : "password"}
      autoComplete={masks ? "off" : "new-password"}
      autoCapitalize="off"
      autoCorrect="off"
      spellCheck={false}
      data-1p-ignore
      data-bwignore
      data-lpignore="true"
      data-form-type="other"
      className="font-mono [-webkit-text-security:disc]"
    />
  );
}
