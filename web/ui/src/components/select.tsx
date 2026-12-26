// SPDX-License-Identifier: Apache-2.0
import { Select as BaseSelect } from "@base-ui/react/select";
import { Check, ChevronDown } from "lucide-react";
import { useEffect, useImperativeHandle, useRef, type ReactNode, type Ref } from "react";

export interface SelectOption<T extends string> {
  value: T;
  label: string;
  disabled?: boolean;
  group?: string;
  /** Toolbar choices keep their icon in the trigger and their hint in the menu. */
  icon?: ReactNode;
  hint?: string;
  description?: string;
  /** Keep a short distinguishing suffix readable when the label is clipped. */
  suffix?: string;
}

export interface SelectProps<T extends string> {
  label: string;
  options: SelectOption<T>[];
  value: T;
  onValueChange: (value: T) => void;
  disabled?: boolean;
  id?: string;
  required?: boolean;
  size?: "compact" | "field" | "icon" | "toolbar";
  "aria-describedby"?: string;
  className?: string;
  ref?: Ref<HTMLButtonElement>;
}

const triggerStyles = {
  compact: "ui-control h-8 gap-2 bg-raised px-2.5 text-xs",
  field: "ui-input h-10 gap-2 px-3 text-sm",
  icon: "size-8 shrink-0 justify-center gap-2",
  toolbar: "h-9 gap-1.5 px-2 text-sm font-medium",
};

function toolbarLabel(option: SelectOption<string>) {
  return (
    <>
      <span className="truncate">{option.label}</span>
      {option.suffix && <span className="shrink-0 font-mono text-xs text-muted-foreground">{option.suffix}</span>}
    </>
  );
}

/** A compact themed choice with keyboard navigation, typeahead and focus return. */
export function Select<T extends string>({
  label,
  options,
  value,
  onValueChange,
  disabled,
  id,
  required,
  size = "compact",
  "aria-describedby": describedBy,
  className,
  ref,
}: SelectProps<T>) {
  const trigger = useRef<HTMLButtonElement>(null);
  const deferredFocus = useRef<Element | null>(null);
  useImperativeHandle(ref, () => trigger.current!, []);
  useEffect(() => {
    if (disabled || !deferredFocus.current || !trigger.current) return;
    const doc = trigger.current.ownerDocument;
    const active = doc.activeElement;
    if (active === deferredFocus.current || active === doc.body || !active?.isConnected) {
      trigger.current.focus({ preventScroll: true });
    }
    deferredFocus.current = null;
  }, [disabled]);
  const groups = new Map<string | undefined, SelectOption<T>[]>();
  for (const option of options) {
    const items = groups.get(option.group) ?? [];
    items.push(option);
    groups.set(option.group, items);
  }
  const toolbar = size === "toolbar";
  const current = toolbar ? options.find((option) => option.value === value) : undefined;
  const item = (option: SelectOption<T>) => (
    <BaseSelect.Item
      key={option.value}
      value={option.value}
      label={option.suffix ? `${option.label} ${option.suffix}` : option.label}
      disabled={option.disabled}
      title={option.description}
      aria-description={option.description}
      className={[
        "grid cursor-default gap-2 rounded-md px-2.5 py-2 outline-none select-none data-disabled:opacity-45",
        toolbar
          ? "min-h-10 grid-cols-[1rem_minmax(0,1fr)_1rem] items-center transition-colors duration-(--duration-micro) focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring data-highlighted:bg-inset"
          : "min-h-8 grid-cols-[1rem_minmax(0,1fr)] items-start data-highlighted:bg-primary data-highlighted:text-primary-foreground",
      ].join(" ")}
    >
      {toolbar && (
        <span aria-hidden="true" className="text-muted-foreground">
          {option.icon}
        </span>
      )}
      <span aria-hidden="true" className={`grid size-4 place-items-center ${toolbar ? "order-last text-primary" : ""}`}>
        <BaseSelect.ItemIndicator>
          <Check className={toolbar ? "size-4" : "size-3.5"} />
        </BaseSelect.ItemIndicator>
      </span>
      {toolbar ? (
        <span className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3">
          <BaseSelect.ItemText className="flex min-w-0 items-baseline gap-1.5 text-sm font-medium">
            {toolbarLabel(option)}
          </BaseSelect.ItemText>
          {option.hint && <span className="text-xs text-muted-foreground">{option.hint}</span>}
        </span>
      ) : (
        <BaseSelect.ItemText className="min-w-0 wrap-anywhere">{option.label}</BaseSelect.ItemText>
      )}
    </BaseSelect.Item>
  );
  return (
    <BaseSelect.Root
      items={options}
      value={value}
      disabled={disabled}
      required={required}
      onValueChange={(next) => {
        if (next !== null && next !== value) onValueChange(next);
      }}
    >
      <BaseSelect.Trigger
        ref={trigger}
        id={id}
        aria-label={label}
        title={
          size === "icon" ? label : current && [current.label, current.suffix, current.hint].filter(Boolean).join(" · ")
        }
        aria-description={current && [current.label, current.hint, current.description].filter(Boolean).join(" · ")}
        aria-describedby={describedBy}
        className={[
          "inline-flex min-w-0 items-center justify-between rounded-md text-foreground",
          triggerStyles[size],
          "transition-[background-color,box-shadow] duration-(--duration-micro) hover:bg-inset data-popup-open:bg-inset",
          "disabled:cursor-not-allowed disabled:opacity-55",
          className,
        ]
          .filter(Boolean)
          .join(" ")}
      >
        {current?.icon && (
          <span aria-hidden="true" className="shrink-0">
            {current.icon}
          </span>
        )}
        {current ? (
          <BaseSelect.Value className="flex min-w-0 items-baseline gap-1.5 max-[28rem]:sr-only">
            {toolbarLabel(current)}
          </BaseSelect.Value>
        ) : (
          size !== "icon" && <BaseSelect.Value className="min-w-0 flex-1 truncate text-left" />
        )}
        <BaseSelect.Icon className="transition-transform duration-(--duration-state) ease-(--ease-out) data-popup-open:rotate-180">
          <ChevronDown aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground" />
        </BaseSelect.Icon>
      </BaseSelect.Trigger>
      <BaseSelect.Portal>
        <BaseSelect.Positioner
          align="end"
          sideOffset={4}
          collisionPadding={8}
          alignItemWithTrigger={false}
          className="z-50 outline-none"
        >
          <BaseSelect.Popup
            finalFocus={
              disabled
                ? () => {
                    if (trigger.current) {
                      // Selection may disable the field until its refreshed choices arrive.
                      deferredFocus.current = trigger.current.ownerDocument.activeElement;
                    }
                    return false;
                  }
                : true
            }
            className={[
              "scoplen-menu overflow-hidden rounded-lg border-(length:--scoplen-border-width) border-border bg-raised p-1 text-xs text-foreground shadow-(--scoplen-shadow-popover) outline-none",
              toolbar
                ? "min-w-[min(14rem,calc(100vw-1rem))] max-w-[min(20rem,calc(100vw-1rem))]"
                : "min-w-(--anchor-width) max-w-[min(30rem,calc(100vw-1rem))]",
            ].join(" ")}
          >
            <BaseSelect.List aria-label={label} className="max-h-[min(20rem,var(--available-height))] overflow-y-auto">
              {Array.from(groups, ([group, items]) =>
                group ? (
                  <BaseSelect.Group key={group}>
                    <BaseSelect.GroupLabel className="px-2.5 pt-2 pb-1 text-xs font-medium text-muted-foreground">
                      {group}
                    </BaseSelect.GroupLabel>
                    {items.map(item)}
                  </BaseSelect.Group>
                ) : (
                  items.map(item)
                ),
              )}
            </BaseSelect.List>
          </BaseSelect.Popup>
        </BaseSelect.Positioner>
      </BaseSelect.Portal>
    </BaseSelect.Root>
  );
}
