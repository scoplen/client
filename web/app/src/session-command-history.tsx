// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, IconButton } from "@scoplen/ui";
import { Check, Clipboard, Copy, Play, Search, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

/** A command captured by the owning terminal for this session only. */
export interface SessionCommandHistoryItem {
  id: string;
  command: string;
  at?: number;
}

export interface SessionCommandHistoryLabels {
  title: string;
  description?: string;
  close: string;
  search: string;
  searchPlaceholder: string;
  clear: string;
  clearTitle: string;
  empty: string;
  insert: string;
  run: string;
  copy: string;
  copied: string;
  recent: string;
  insertFailed: string;
  copyFailed: string;
}

const defaultLabels: SessionCommandHistoryLabels = {
  title: "Command history",
  description: "Commands sent from Run on active terminals to this session.",
  close: "Close command history",
  search: "Search command history",
  searchPlaceholder: "Filter commands",
  clear: "Clear",
  clearTitle: "Clear command history",
  empty: "No commands in this session.",
  insert: "Insert command",
  run: "Review command",
  copy: "Copy command",
  copied: "Copied",
  recent: "Recent commands",
  insertFailed: "Check the terminal before trying again.",
  copyFailed: "Clipboard unavailable.",
};

function relativeTime(at: number | undefined, now: number): string {
  if (!at || !Number.isFinite(at)) return "";
  const seconds = Math.max(0, Math.floor((now - at) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h`;
}

/**
 * In-memory command history for one terminal session.
 *
 * The parent owns capture and execution. This component never reads terminal
 * input, writes to storage, or attempts to infer whether a command is safe.
 */
export function SessionCommandHistory({
  open,
  items,
  onClose,
  onInsert,
  onRun,
  onCopy,
  onClear,
  finalFocus,
  labels: suppliedLabels,
}: {
  open: boolean;
  items: readonly SessionCommandHistoryItem[];
  onClose: () => void;
  onInsert: (command: string) => Promise<void>;
  onRun: (command: string) => void | Promise<void>;
  onCopy: (command: string) => void | Promise<void>;
  onClear?: () => void;
  finalFocus?: () => HTMLElement | null;
  labels?: Partial<SessionCommandHistoryLabels>;
}) {
  const labels = { ...defaultLabels, ...suppliedLabels };
  const [query, setQuery] = useState("");
  const [copied, setCopied] = useState<string | null>(null);
  const [issue, setIssue] = useState<string | null>(null);
  const [running, setRunning] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const search = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() => search.current?.focus());
    const reset = requestAnimationFrame(() => {
      setQuery("");
      setIssue(null);
      setCopied(null);
      setRunning(null);
      setNow(Date.now());
    });
    return () => {
      cancelAnimationFrame(frame);
      cancelAnimationFrame(reset);
    };
  }, [open]);

  const filtered = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    const seen = new Set<string>();
    return items
      .slice()
      .reverse()
      .filter((item) => {
        const command = item.command.trim();
        if (!command || seen.has(command)) return false;
        seen.add(command);
        return !normalized || command.toLowerCase().includes(normalized);
      })
      .slice(0, 100);
  }, [items, query]);

  const copy = async (item: SessionCommandHistoryItem) => {
    try {
      setIssue(null);
      await onCopy(item.command);
      setCopied(item.id);
      window.setTimeout(() => setCopied((current) => (current === item.id ? null : current)), 1200);
    } catch {
      setIssue(labels.copyFailed);
      setCopied(null);
    }
  };

  const insert = async (item: SessionCommandHistoryItem) => {
    if (running) return;
    setRunning(item.id);
    try {
      setIssue(null);
      await onInsert(item.command);
      onClose();
    } catch {
      setIssue(labels.insertFailed);
    } finally {
      setRunning(null);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      title={labels.title}
      description={labels.description}
      closeLabel={labels.close}
      finalFocus={finalFocus}
      footer={null}
    >
      <div className="flex min-h-0 flex-col gap-3">
        {issue ? (
          <p role="alert" className="m-0 text-sm text-attention">
            {issue}
          </p>
        ) : null}
        <label className="relative block">
          <span className="sr-only">{labels.search}</span>
          <Search
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
          />
          <input
            ref={search}
            aria-label={labels.search}
            placeholder={labels.searchPlaceholder}
            value={query}
            onChange={(event) => setQuery(event.currentTarget.value)}
            className="ui-input h-9 w-full pl-9!"
            autoComplete="off"
            spellCheck={false}
          />
        </label>
        <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
          <span>
            {labels.recent} · <span className="tabular-nums">{filtered.length}</span>
          </span>
          {onClear && items.length > 0 ? (
            <Button variant="ghost" className="h-7 gap-1 px-2 text-xs" onClick={onClear} title={labels.clearTitle}>
              <Trash2 aria-hidden="true" className="size-3.5" />
              {labels.clear}
            </Button>
          ) : null}
        </div>
        <div className="max-h-[min(50vh,28rem)] overflow-y-auto rounded-md border border-border/70">
          {filtered.length === 0 ? (
            <p className="m-0 px-4 py-8 text-center text-sm text-muted-foreground">{labels.empty}</p>
          ) : (
            <ul className="m-0 list-none divide-y divide-border/70 p-0">
              {filtered.map((item) => (
                <li key={item.id} className="group flex min-w-0 items-center gap-2 px-3 py-2">
                  <code className="min-w-0 flex-1 overflow-x-auto whitespace-pre-wrap wrap-anywhere font-mono text-xs leading-5 text-foreground">
                    {item.command}
                  </code>
                  {item.at ? (
                    <time className="shrink-0 text-[0.6875rem] tabular-nums text-muted-foreground">
                      {relativeTime(item.at, now)}
                    </time>
                  ) : null}
                  <div className="flex shrink-0 items-center gap-0.5 opacity-70 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100">
                    <IconButton label={labels.insert} disabled={running !== null} onClick={() => void insert(item)}>
                      <Clipboard aria-hidden="true" className="size-4" />
                    </IconButton>
                    <IconButton
                      label={copied === item.id ? labels.copied : labels.copy}
                      onClick={() => void copy(item)}
                    >
                      {copied === item.id ? (
                        <Check aria-hidden="true" className="size-4" />
                      ) : (
                        <Copy aria-hidden="true" className="size-4" />
                      )}
                    </IconButton>
                    <IconButton label={labels.run} disabled={running !== null} onClick={() => void onRun(item.command)}>
                      <Play aria-hidden="true" className="size-4" />
                    </IconButton>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Dialog>
  );
}
