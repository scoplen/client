// SPDX-License-Identifier: Apache-2.0
import { IconButton } from "@scoplen/ui";
import type { ScoplenTerminalElement } from "@scoplen/terminal";
import { ArrowDown, ArrowUp, CaseSensitive, Search, X } from "lucide-react";
import { useEffect, useId, useState, type RefObject } from "react";
import { useI18n } from "./i18n";

export function SessionSearch({
  open,
  active,
  terminal,
  input,
  onClose,
}: {
  open: boolean;
  active: boolean;
  terminal: RefObject<ScoplenTerminalElement | null>;
  input: RefObject<HTMLInputElement | null>;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const hintId = useId();
  const resultId = useId();
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<"idle" | "match" | "none" | "error">("idle");

  useEffect(() => {
    if (open && active) input.current?.focus();
  }, [open, active, input]);

  const clear = () => {
    try {
      terminal.current?.clearSearch();
      setResult("idle");
    } catch {
      setResult("error");
    }
  };
  const close = () => {
    clear();
    onClose();
  };
  const find = (previous = false) => {
    if (!query) return clear();
    try {
      const element = terminal.current;
      if (!element) return setResult("error");
      const options = { caseSensitive: true, regex: false, wholeWord: false };
      const found = previous ? element.findPrevious(query, options) : element.findNext(query, options);
      setResult(found ? "match" : "none");
    } catch {
      setResult("error");
    }
  };

  if (!open) return null;
  return (
    <form
      role="search"
      className="absolute inset-0 flex items-center gap-1 overflow-auto bg-background px-2 text-xs text-muted-foreground"
      aria-label={t("session.find.open")}
      onSubmit={(event) => {
        event.preventDefault();
        find();
      }}
      onKeyDown={(event) => {
        if (event.nativeEvent.isComposing) return;
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          close();
        } else if (event.key === "Enter" && event.target === input.current) {
          event.preventDefault();
          event.stopPropagation();
          find(event.shiftKey);
        }
      }}
    >
      <label className="relative flex min-w-20 flex-1 items-center">
        <Search aria-hidden="true" className="pointer-events-none absolute left-2 size-4" />
        <input
          ref={input}
          aria-label={t("session.find.query")}
          placeholder={t("session.find.query")}
          value={query}
          aria-describedby={result === "idle" ? hintId : `${hintId} ${resultId}`}
          aria-invalid={result === "error" || undefined}
          autoComplete="off"
          spellCheck={false}
          className="ui-input h-8 w-full min-w-0 pr-8 pl-8 text-sm"
          onChange={(event) => {
            setQuery(event.currentTarget.value);
            clear();
          }}
        />
        <span className="absolute right-2" title={t("session.find.hint")}>
          <CaseSensitive aria-hidden="true" className="size-4" />
        </span>
      </label>
      <span id={hintId} className="sr-only">
        {t("session.find.hint")}
      </span>
      {result !== "idle" ? (
        <p
          id={resultId}
          role={result === "error" ? "alert" : "status"}
          className={
            result === "match"
              ? "sr-only"
              : `mx-1 my-0 max-h-full max-w-[40%] overflow-y-auto leading-tight ${result === "error" ? "text-attention" : ""}`
          }
        >
          {t(`session.find.${result}`)}
        </p>
      ) : null}
      <IconButton
        label={t("session.find.previous")}
        disabled={!query}
        onClick={() => find(true)}
        aria-keyshortcuts="Shift+Enter"
      >
        <ArrowUp aria-hidden="true" className="size-4" />
      </IconButton>
      <IconButton label={t("session.find.next")} disabled={!query} type="submit" aria-keyshortcuts="Enter">
        <ArrowDown aria-hidden="true" className="size-4" />
      </IconButton>
      <IconButton label={t("session.find.close")} onClick={close}>
        <X aria-hidden="true" className="size-4" />
      </IconButton>
    </form>
  );
}
