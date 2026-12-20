// SPDX-License-Identifier: Apache-2.0
import { IconButton } from "@scoplen/ui";
import type { ScoplenTerminalElement } from "@scoplen/terminal";
import { ArrowDown, ArrowUp, CaseSensitive, Highlighter, Search, SearchX, WholeWord, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type RefObject } from "react";
import { useI18n } from "./i18n";

const toggles = [
  ["matchCase", CaseSensitive],
  ["wholeWord", WholeWord],
  ["highlight", Highlighter],
] as const;

function highlights(element: ScoplenTerminalElement) {
  const theme = element.profile.theme;
  const match = theme?.yellow ?? theme?.foreground ?? "#c98a12";
  const current = theme?.cursor ?? theme?.foreground ?? "#1f7f7b";
  return {
    matchBorder: match,
    matchOverviewRuler: match,
    activeMatchBorder: current,
    activeMatchColorOverviewRuler: current,
  };
}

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
  const [modes, setModes] = useState({ matchCase: true, wholeWord: false, highlight: false });
  const pending = useRef<number | undefined>(undefined);
  const composing = useRef(false);
  const [result, setResult] = useState<"idle" | "match" | "none" | "error">("idle");

  useEffect(() => {
    if (open && active) input.current?.focus();
    return () => {
      window.clearTimeout(pending.current);
      composing.current = false;
    };
  }, [open, active, input]);

  const clear = () => {
    window.clearTimeout(pending.current);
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
  const find = (previous = false, settings = modes, term = query) => {
    window.clearTimeout(pending.current);
    if (composing.current || !active) return;
    if (!term) return clear();
    try {
      const element = terminal.current;
      if (!element) return setResult("error");
      const options = {
        caseSensitive: settings.matchCase,
        regex: false,
        wholeWord: settings.wholeWord,
        ...(settings.highlight && { decorations: highlights(element) }),
      };
      const found = previous ? element.findPrevious(term, options) : element.findNext(term, options);
      setResult(found ? "match" : "none");
    } catch {
      setResult("error");
    }
  };
  const update = (value: string) => {
    setQuery(value);
    clear();
    if (active && value && !composing.current) {
      pending.current = window.setTimeout(() => find(false, modes, value), 180);
    }
  };

  if (!open) return null;
  return (
    <form
      role="search"
      className="absolute inset-0 flex items-center gap-0.5 overflow-x-auto bg-background px-1 text-xs text-muted-foreground @md:gap-1 @md:px-2"
      aria-label={t("session.find.open")}
      onSubmit={(event) => {
        event.preventDefault();
        find();
      }}
      onKeyDown={(event) => {
        if (composing.current || event.nativeEvent.isComposing || event.keyCode === 229) return;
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
      <div className="relative flex min-w-16 flex-1 items-center">
        {result === "none" || result === "error" ? (
          <span className="absolute left-2 text-attention" title={t(`session.find.${result}`)}>
            <SearchX aria-hidden="true" className="size-4" />
          </span>
        ) : (
          <Search aria-hidden="true" className="pointer-events-none absolute left-2 size-4" />
        )}
        <input
          ref={input}
          aria-label={t("session.find.query")}
          placeholder={t("session.find.query")}
          value={query}
          aria-describedby={result === "idle" ? hintId : `${hintId} ${resultId}`}
          aria-invalid={result === "error" || undefined}
          autoComplete="off"
          spellCheck={false}
          className="ui-input h-8 w-full min-w-0 pl-8! text-sm"
          onCompositionStart={() => {
            window.clearTimeout(pending.current);
            composing.current = true;
          }}
          onCompositionEnd={(event) => {
            composing.current = false;
            update(event.currentTarget.value);
          }}
          onChange={(event) => update(event.currentTarget.value)}
        />
      </div>
      <span id={hintId} className="sr-only">
        {t("session.find.hint")}
      </span>
      {result !== "idle" ? (
        <p
          id={resultId}
          role={result === "error" ? "alert" : "status"}
          className={
            result === "match" ? "sr-only" : "sr-only @2xl:not-sr-only @2xl:mx-1 @2xl:my-0 @2xl:text-attention"
          }
        >
          {t(`session.find.${result}`)}
        </p>
      ) : null}
      {toggles.map(([mode, Icon]) => (
        <IconButton
          key={mode}
          label={t(`session.find.${mode}`)}
          pressed={modes[mode]}
          className="size-7! aria-pressed:bg-primary/15 aria-pressed:ring-1 aria-pressed:ring-inset aria-pressed:ring-primary/40"
          onClick={() => {
            const next = { ...modes, [mode]: !modes[mode] };
            setModes(next);
            if (query) {
              clear();
              find(false, next);
            }
            input.current?.focus();
          }}
        >
          <Icon aria-hidden="true" className="size-4" />
        </IconButton>
      ))}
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
