// SPDX-License-Identifier: Apache-2.0
import { Check } from "lucide-react";
import type { InputHTMLAttributes, Ref } from "react";

export interface CheckboxProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  ref?: Ref<HTMLInputElement>;
}

/**
 * A compact, theme-aware checkbox. The native input remains in the tree so
 * forms, keyboard interaction, labels, and assistive technology keep their
 * normal semantics while the visible control follows Scoplen's UI system.
 */
export function Checkbox({ className, ref, ...rest }: CheckboxProps) {
  return (
    <span className={["relative inline-grid size-4 shrink-0 place-items-center", className].filter(Boolean).join(" ")}>
      <input
        {...rest}
        ref={ref}
        type="checkbox"
        className="peer absolute inset-0 z-10 m-0 size-full cursor-pointer appearance-none rounded-sm disabled:cursor-not-allowed"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 rounded-sm border-(length:--scoplen-border-width) border-border-strong bg-raised transition-[background-color,border-color,box-shadow] duration-(--duration-micro) peer-checked:border-primary peer-checked:bg-primary peer-disabled:opacity-55 peer-focus-visible:outline-2 peer-focus-visible:outline-ring peer-focus-visible:outline-offset-2"
      />
      <Check
        aria-hidden="true"
        className="pointer-events-none relative z-1 size-3 text-primary-foreground opacity-0 transition-opacity duration-(--duration-micro) peer-checked:opacity-100"
        strokeWidth={3}
      />
    </span>
  );
}
