// SPDX-License-Identifier: Apache-2.0
import { Button, Checkbox, Confirm, Dialog, TextAreaField } from "@scoplen/ui";
import { Check, LoaderCircle, RotateCcw, X } from "lucide-react";
import { useRef, useState } from "react";
import type { SnippetTarget } from "./session-snippets";

export type BatchSendResult = "sent" | "failed" | "unavailable" | "unknown";

export interface SessionBatchLabels {
  title: string;
  description: string;
  close: string;
  command: string;
  placeholder: string;
  targets: string;
  selectAll: string;
  clearSelection: string;
  run: string;
  retry: string;
  cancel: string;
  empty: string;
  noSelection: string;
  required: string;
  invalidCommand: string;
  confirmTitle: string;
  confirmBody: string;
  confirm: string;
  status: Record<BatchSendResult | "pending" | "running", string>;
}

export function batchTargetKey(target: Pick<SnippetTarget, "sessionId" | "transportId">) {
  return `${target.sessionId}:${target.transportId}`;
}

/** Flag common destructive patterns for review. This is not a shell parser or a policy boundary. */
export function isDangerousBatchCommand(command: string) {
  return /(^|[\s;&|(/])(?:sudo|rm|mkfs|dd|shutdown|reboot|poweroff|halt|kill(?:all)?|systemctl\s+(?:stop|disable|restart)|docker\s+(?:rm|system\s+prune)|DROP\s+DATABASE|TRUNCATE)\b/i.test(
    command.trim(),
  );
}

const initialLabels: SessionBatchLabels = {
  title: "Run on active terminals",
  description: "Send one command to selected active terminals. The command stays in memory only.",
  close: "Close batch run",
  command: "Command",
  placeholder: "Enter one command",
  targets: "Active terminals",
  selectAll: "Select all",
  clearSelection: "Clear selection",
  run: "Run command",
  retry: "Retry failed",
  cancel: "Cancel",
  empty: "Open at least one connected terminal first.",
  noSelection: "Select at least one terminal.",
  required: "Enter a command.",
  invalidCommand: "Use one line without control characters.",
  confirmTitle: "Run a potentially destructive command?",
  confirmBody: "This command may change or delete data on the selected terminals. Review it before sending.",
  confirm: "Send command",
  status: {
    pending: "Waiting",
    running: "Sending",
    sent: "Sent",
    failed: "Failed",
    unavailable: "Unavailable",
    unknown: "Delivery unknown",
  },
};

type Status = "pending" | "running" | BatchSendResult;

interface BatchProps {
  targets: readonly SnippetTarget[];
  initialSessionId?: string;
  initialCommand?: string;
  onClose: () => void;
  finalFocus?: () => HTMLElement | null;
  send: (target: SnippetTarget, bytes: Uint8Array) => Promise<BatchSendResult>;
  onSent?: (command: string, target: SnippetTarget) => void;
  labels?: Partial<Omit<SessionBatchLabels, "status">> & { status?: Partial<SessionBatchLabels["status"]> };
}

interface BatchRequest {
  command: string;
  targets: SnippetTarget[];
}

export function SessionBatchDialog({ open, ...props }: BatchProps & { open: boolean }) {
  return open ? <BatchRun {...props} /> : null;
}

function BatchRun({
  targets,
  initialSessionId,
  initialCommand = "",
  onClose,
  finalFocus,
  send,
  onSent,
  labels: suppliedLabels,
}: BatchProps) {
  const labels: SessionBatchLabels = {
    ...initialLabels,
    ...suppliedLabels,
    status: { ...initialLabels.status, ...suppliedLabels?.status },
  };
  const [command, setCommand] = useState(initialCommand);
  const targetMap = new Map(targets.map((target) => [batchTargetKey(target), target]));
  const [chosen, setChosen] = useState(() =>
    targets.filter((target) => !initialSessionId || target.sessionId === initialSessionId).map(batchTargetKey),
  );
  const [outcomes, setOutcomes] = useState<Record<string, { target: SnippetTarget; status: Status }>>({});
  const [error, setError] = useState<string | null>(null);
  const [review, setReview] = useState<BatchRequest | null>(null);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);

  const rows = new Map(targetMap);
  for (const [key, outcome] of Object.entries(outcomes)) {
    if (!rows.has(key)) rows.set(key, outcome.target);
  }
  const selected = [...targetMap.values()].filter((target) => chosen.includes(batchTargetKey(target)));
  const failed = selected.filter((target) => outcomes[batchTargetKey(target)]?.status === "failed");

  const toggle = (key: string) => {
    setChosen((current) => (current.includes(key) ? current.filter((value) => value !== key) : [...current, key]));
  };

  const run = async (request: BatchRequest) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    const bytes = new TextEncoder().encode(`${request.command}\r`);
    try {
      await Promise.all(
        request.targets.map(async (target) => {
          const key = batchTargetKey(target);
          const live = targetMap.get(key);
          const record = (status: Status) => setOutcomes((current) => ({ ...current, [key]: { target, status } }));
          if (!live?.canSend()) return record("unavailable");
          record("running");
          let result: BatchSendResult;
          try {
            result = await send(live, bytes);
          } catch {
            // Losing the IPC response does not prove the command was never queued.
            result = "unknown";
          }
          record(result);
          if (result === "sent") onSent?.(request.command, live);
        }),
      );
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };

  const requestRun = (candidates: SnippetTarget[]) => {
    if (inFlight.current || review) return;
    if (!command.trim()) return setError(labels.required);
    if (/[\p{Cc}\p{Zl}\p{Zp}]/u.test(command)) return setError(labels.invalidCommand);
    if (!candidates.length) return setError(targetMap.size ? labels.noSelection : labels.empty);
    setError(null);
    const request = { command, targets: candidates };
    if (isDangerousBatchCommand(command)) setReview(request);
    else void run(request);
  };

  return (
    <>
      <Dialog
        open
        onOpenChange={(next) => !next && !inFlight.current && onClose()}
        title={labels.title}
        description={labels.description}
        closeLabel={labels.close}
        finalFocus={finalFocus}
        wide
        footer={
          <>
            <Button variant="ghost" onClick={onClose} disabled={busy}>
              {labels.cancel}
            </Button>
            <Button variant="primary" onClick={() => requestRun(selected)} disabled={busy || !selected.length}>
              {labels.run}
            </Button>
          </>
        }
      >
        <div className="grid min-h-0 gap-5 lg:grid-cols-[minmax(0,1.15fr)_minmax(20rem,0.85fr)]">
          <TextAreaField
            label={labels.command}
            placeholder={labels.placeholder}
            value={command}
            disabled={busy}
            onChange={(event) => {
              setCommand(event.currentTarget.value);
              setOutcomes({});
              setError(null);
            }}
            error={error ?? undefined}
            autoFocus
            spellCheck={false}
            rows={4}
          />
          <section aria-label={labels.targets} className="min-w-0">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
              <h3 className="m-0 text-sm font-medium">{labels.targets}</h3>
              <div className="flex flex-wrap gap-1">
                <Button
                  variant="ghost"
                  className="h-7 px-2 text-xs whitespace-nowrap"
                  onClick={() => setChosen([...targetMap.keys()])}
                  disabled={busy}
                >
                  {labels.selectAll}
                </Button>
                <Button
                  variant="ghost"
                  className="h-7 px-2 text-xs whitespace-nowrap"
                  onClick={() => setChosen([])}
                  disabled={busy}
                >
                  {labels.clearSelection}
                </Button>
              </div>
            </div>
            {!rows.size ? (
              <p className="m-0 text-sm text-muted-foreground">{labels.empty}</p>
            ) : (
              <ul className="m-0 max-h-64 list-none space-y-1 overflow-y-auto p-0">
                {[...rows].map(([key, target]) => {
                  const status = outcomes[key]?.status ?? "pending";
                  return (
                    <li
                      key={key}
                      className="flex min-w-0 items-center gap-2 rounded-md border border-border/70 px-2 py-1.5"
                    >
                      <Checkbox
                        checked={targetMap.has(key) && chosen.includes(key)}
                        onChange={() => toggle(key)}
                        disabled={busy || !targetMap.has(key)}
                        aria-label={target.target}
                      />
                      <span className="min-w-0 flex-1 truncate text-sm" title={target.target}>
                        {target.target}
                      </span>
                      <span className="flex shrink-0 items-center gap-1 text-xs text-muted-foreground">
                        {status === "running" ? (
                          <LoaderCircle aria-hidden="true" className="size-3.5 animate-spin" />
                        ) : null}
                        {status === "sent" ? <Check aria-hidden="true" className="size-3.5 text-primary" /> : null}
                        {status === "failed" || status === "unavailable" || status === "unknown" ? (
                          <X aria-hidden="true" className="size-3.5 text-attention" />
                        ) : null}
                        {labels.status[status]}
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
        {failed.length ? (
          <div className="mt-4 flex items-center justify-between gap-3 border-t border-border/70 pt-3">
            <p className="m-0 text-xs text-attention">{labels.status.failed}</p>
            <Button variant="secondary" className="h-8 px-2 text-xs" onClick={() => requestRun(failed)} disabled={busy}>
              <RotateCcw aria-hidden="true" className="size-3.5" />
              {labels.retry}
            </Button>
          </div>
        ) : null}
      </Dialog>
      <Confirm
        open={!!review}
        onOpenChange={(next) => !next && setReview(null)}
        title={labels.confirmTitle}
        body={
          <>
            <p className="m-0">{labels.confirmBody}</p>
            <pre className="my-3 whitespace-pre-wrap wrap-anywhere font-mono text-xs">{review?.command}</pre>
            <ul className="m-0 list-disc pl-5">
              {review?.targets.map((target) => (
                <li key={batchTargetKey(target)} className="wrap-anywhere">
                  {target.target}
                </li>
              ))}
            </ul>
          </>
        }
        confirmLabel={labels.confirm}
        cancelLabel={labels.cancel}
        onConfirm={() => {
          setReview(null);
          if (review) void run(review);
        }}
        busy={busy}
        destructive
      />
    </>
  );
}
