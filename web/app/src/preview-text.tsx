// SPDX-License-Identifier: Apache-2.0
import { IconButton } from "@scoplen/ui";
import { ArrowDown, ArrowUp, Braces, ChevronLeft, ChevronRight, CornerDownLeft, Search, WrapText } from "lucide-react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useI18n } from "./i18n";

// A legal 256 KiB preview can contain over 260,000 line breaks.
const pageSize = 400;

// Validate first, then change whitespace only. Stringifying the parsed object
// would lose duplicate keys, numeric precision, escapes and key order.
function formatJson(source: string): string | null {
  if (!/^\s*[[{]/.test(source)) return null;
  try {
    JSON.parse(source);
  } catch {
    return null;
  }
  let result = "";
  let depth = 0;
  let previous = "";
  for (const [token] of source.matchAll(/"(?:[^"\\]|\\.)*"|[^\s]/g)) {
    if (token === "}" || token === "]") depth--;
    const opening = previous === "{" || previous === "[";
    const closing = token === "}" || token === "]";
    if ((opening || closing || previous === ",") && !(opening && closing)) {
      result += "\n" + "  ".repeat(depth);
    }
    result += token === ":" ? ": " : token;
    if (token === "{" || token === "[") depth++;
    if (depth > 64 || result.length > 1024 * 1024) return null;
    previous = token;
  }
  return result === source ? null : result;
}

function offsets(text: string) {
  const starts = [0];
  for (const match of text.matchAll(/\r\n?|\n/g)) {
    const start = match.index + match[0].length;
    if (start < text.length) starts.push(start);
  }
  return starts;
}

function lineAt(starts: number[], offset: number) {
  let low = 0;
  let high = starts.length;
  while (low + 1 < high) {
    const mid = Math.floor((low + high) / 2);
    if (starts[mid]! <= offset) low = mid;
    else high = mid;
  }
  return low;
}

export function PreviewText({ text }: { text: string }) {
  const { t } = useI18n();
  const formatted = useMemo(() => formatJson(text), [text]);
  const [pretty, setPretty] = useState(false);
  const [wrap, setWrap] = useState(false);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [line, setLine] = useState(0);
  const [jump, setJump] = useState("");
  const [invalid, setInvalid] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const jumpField = useRef<HTMLInputElement>(null);
  const mark = useRef<HTMLElement>(null);
  const selected = useRef<HTMLSpanElement>(null);
  const body = useRef<HTMLPreElement>(null);
  const source = pretty && formatted ? formatted : text;
  const starts = useMemo(() => offsets(source), [source]);
  const matches = useMemo(() => {
    const found: number[] = [];
    if (query) {
      for (let at = source.indexOf(query); at !== -1; at = source.indexOf(query, at + query.length)) found.push(at);
    }
    return found;
  }, [source, query]);
  const match = matches[cursor];
  const active = match === undefined ? line : lineAt(starts, match);
  const first = Math.floor(active / pageSize) * pageSize;
  const end = Math.min(first + pageSize, starts.length);

  useEffect(() => {
    const shortcuts = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.isComposing || event.altKey || event.shiftKey) return;
      const target = event.target;
      if (
        !(target instanceof Element) ||
        target.closest('[role="dialog"]') !== root.current?.closest('[role="dialog"]')
      )
        return;
      const field =
        event.key.toLowerCase() === "f" ? search.current : event.key.toLowerCase() === "g" ? jumpField.current : null;
      if (!field) return;
      event.preventDefault();
      event.stopPropagation();
      field.focus();
      field.select();
    };
    window.addEventListener("keydown", shortcuts, true);
    return () => window.removeEventListener("keydown", shortcuts, true);
  }, []);

  useLayoutEffect(() => {
    if (!body.current) return;
    const target = mark.current ?? selected.current;
    if (!target) return;
    // Scroll the preview only. Scrolling the document would move the dialog toolbar.
    const box = body.current.getBoundingClientRect();
    const goal = target.getBoundingClientRect();
    body.current.scrollTop += goal.top - box.top - box.height / 3;
    body.current.scrollLeft =
      mark.current && !wrap ? body.current.scrollLeft + goal.left - box.left - box.width / 3 : 0;
  }, [active, match, wrap, source]);

  const move = (by: number) => {
    if (matches.length) setCursor((current) => (current + by + matches.length) % matches.length);
  };
  const go = (index: number) => {
    setQuery("");
    setCursor(0);
    setLine(index);
    setJump("");
    setInvalid(false);
  };

  return (
    <div ref={root}>
      <div className="mb-2 flex flex-wrap items-center gap-1">
        <div className="relative flex min-w-36 flex-1 items-center">
          <Search aria-hidden="true" className="pointer-events-none absolute left-2 size-4 text-muted-foreground" />
          <input
            type="search"
            ref={search}
            placeholder={t("session.files.preview.find")}
            aria-label={t("session.files.preview.find")}
            aria-keyshortcuts="Control+f Meta+f"
            className="ui-input h-8 w-full min-w-0 pl-8! text-sm"
            spellCheck={false}
            autoComplete="off"
            value={query}
            onChange={(event) => {
              setQuery(event.currentTarget.value);
              setCursor(0);
              setLine(active);
            }}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing) return;
              if (event.key === "Enter") {
                event.preventDefault();
                move(event.shiftKey ? -1 : 1);
              }
            }}
          />
        </div>
        {query && (
          <span role="status" className="px-1 text-xs text-muted-foreground tabular-nums">
            {matches.length ? cursor + 1 + " / " + matches.length : t("session.files.preview.noMatches")}
          </span>
        )}
        <div className="flex items-center gap-0.5">
          <IconButton label={t("session.find.previous")} disabled={!matches.length} onClick={() => move(-1)}>
            <ArrowUp aria-hidden="true" className="size-4" />
          </IconButton>
          <IconButton label={t("session.find.next")} disabled={!matches.length} onClick={() => move(1)}>
            <ArrowDown aria-hidden="true" className="size-4" />
          </IconButton>
          <IconButton label={t("session.files.preview.wrap")} pressed={wrap} onClick={() => setWrap(!wrap)}>
            <WrapText aria-hidden="true" className="size-4" />
          </IconButton>
          {formatted && (
            <IconButton
              label={t("session.files.preview.format")}
              pressed={pretty}
              onClick={() => {
                go(0);
                setPretty(!pretty);
              }}
            >
              <Braces aria-hidden="true" className="size-4" />
            </IconButton>
          )}
        </div>
      </div>
      <pre
        ref={body}
        tabIndex={0}
        aria-label={t("session.files.preview.content")}
        className="m-0 max-h-[42vh] min-h-28 overflow-auto rounded-md border border-border bg-inset py-2 font-mono text-xs leading-5 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
      >
        {starts.slice(first, end).map((start, i) => {
          const index = first + i;
          const value = source.slice(start, starts[index + 1]);
          const offset = index === active && match !== undefined ? match - start : -1;
          return (
            <span
              key={index}
              ref={index === active ? selected : null}
              data-line={index + 1}
              className={
                "relative block min-h-5 pr-2 pl-16 before:absolute before:left-1 before:w-12 before:text-right before:text-muted-foreground before:tabular-nums before:content-[attr(data-line)] before:select-none " +
                (index === active && !query ? "bg-primary/8 " : "") +
                (wrap ? "whitespace-pre-wrap wrap-anywhere" : "w-max min-w-full whitespace-pre")
              }
            >
              <span dir="auto" style={{ unicodeBidi: "plaintext" }}>
                {offset < 0 ? (
                  value
                ) : (
                  <>
                    {value.slice(0, offset)}
                    <mark ref={mark} className="bg-primary text-primary-foreground">
                      {query}
                    </mark>
                    {value.slice(offset + query.length)}
                  </>
                )}
              </span>
            </span>
          );
        })}
      </pre>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <div className="flex items-center tabular-nums">
          {starts.length > pageSize && (
            <IconButton
              label={t("session.files.preview.previousPage")}
              onClick={() => go(first - pageSize)}
              disabled={first === 0}
            >
              <ChevronLeft aria-hidden="true" className="size-4" />
            </IconButton>
          )}
          <span>{t("session.files.preview.range", { start: first + 1, end, total: starts.length })}</span>
          {starts.length > pageSize && (
            <IconButton
              label={t("session.files.preview.nextPage")}
              onClick={() => go(end)}
              disabled={end === starts.length}
            >
              <ChevronRight aria-hidden="true" className="size-4" />
            </IconButton>
          )}
        </div>
        <form
          className="flex items-center gap-1"
          onSubmit={(event) => {
            event.preventDefault();
            const number = Number(jump);
            if (!/^[0-9]+$/.test(jump) || number < 1 || number > starts.length) {
              setInvalid(true);
              return;
            }
            go(number - 1);
          }}
        >
          <input
            ref={jumpField}
            className="ui-input h-8 w-28 px-2 text-xs tabular-nums"
            inputMode="numeric"
            aria-label={t("session.files.preview.go")}
            aria-keyshortcuts="Control+g Meta+g"
            placeholder={t("session.files.preview.go")}
            aria-invalid={invalid}
            autoComplete="off"
            value={jump}
            onChange={(event) => {
              setJump(event.currentTarget.value);
              setInvalid(false);
            }}
          />
          <IconButton label={t("session.files.preview.go")} type="submit">
            <CornerDownLeft aria-hidden="true" className="size-4" />
          </IconButton>
        </form>
      </div>
      {invalid && (
        <p role="alert" className="m-0 text-right text-xs text-attention">
          {t("session.files.preview.invalidLine", { total: starts.length })}
        </p>
      )}
    </div>
  );
}
