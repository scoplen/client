// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, IconButton } from "@scoplen/ui";
import { Check, ChevronRight, Copy, FileCog, RefreshCw, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { useI18n } from "../i18n";
import {
  useInventory,
  type OpenSshExportChoice,
  type OpenSshGeneratedError,
  type OpenSshGeneratedPreview,
  type OpenSshGeneratedResult,
  type OpenSshGeneratedStatus,
} from "./api";
import { OpenSshEntries, SkippedEntries } from "./openssh-export";

function sameDestination(status: OpenSshGeneratedStatus, preview: OpenSshGeneratedPreview) {
  const target = status.destination;
  const source = preview.destination;
  if (target.scope === "local") return source.scope === "local";
  return source.scope === "personal" && source.ownerId === target.ownerId && source.vaultId === target.vaultId;
}

export function GeneratedConfigSettings() {
  const api = useInventory();
  const { t } = useI18n();
  const trigger = useRef<HTMLButtonElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [initial, setInitial] = useState<{
    status: OpenSshGeneratedStatus;
    preview: OpenSshGeneratedPreview;
  } | null>(null);

  const prepare = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const status = await api.generatedOpenSshStatus();
      if (status.status === "error") {
        setError(generatedConfigErrorText(t, status.error));
        return;
      }
      const preview = await api.generatedOpenSshPreview();
      if (preview.status === "error") setError(generatedConfigErrorText(t, preview.error));
      else if (!sameDestination(status.data, preview.data)) setError(t("include.error.contextChanged"));
      else setInitial({ status: status.data, preview: preview.data });
    } catch {
      setError(t("include.error.load"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button
        ref={trigger}
        aria-label={t("include.manage")}
        className="gap-1.5 px-3!"
        title={t("include.body")}
        busy={busy}
        onClick={() => void prepare()}
      >
        <FileCog aria-hidden="true" className="size-4" /> {t("settings.transfer.manage")}
      </Button>
      {error ? (
        <p role="alert" className="order-last basis-full text-sm text-attention">
          {error}
        </p>
      ) : null}
      {initial ? (
        <GeneratedConfigDialog initial={initial} finalFocus={trigger} onClose={() => setInitial(null)} />
      ) : null}
    </>
  );
}

function IncludeLine({ status }: { status: OpenSshGeneratedStatus }) {
  const { t } = useI18n();
  const [result, setResult] = useState<"copied" | "failed" | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(status.includeLine);
      setResult("copied");
    } catch {
      setResult("failed");
    }
  };
  return (
    <div>
      <div className="flex items-center gap-2 rounded-md border border-border bg-inset/50 py-2 pr-1.5 pl-3">
        <code className="min-w-0 flex-1 font-mono text-xs break-all select-all">{status.includeLine}</code>
        <IconButton label={t("include.copy")} onClick={() => void copy()}>
          {result === "copied" ? (
            <Check aria-hidden="true" className="size-4 text-primary" />
          ) : (
            <Copy aria-hidden="true" className="size-4" />
          )}
        </IconButton>
      </div>
      <span role="status" className="sr-only">
        {result === "copied" ? t("include.copied") : null}
      </span>
      {result === "failed" ? (
        <p role="alert" className="mt-2 text-xs text-attention">
          {t("include.copyFailed")}
        </p>
      ) : null}
    </div>
  );
}

function ReviewGroup({ label, count, children }: { label: string; count: number; children: ReactNode }) {
  if (!count) return null;
  return (
    <details className="group">
      <summary className="flex min-h-10 cursor-pointer list-none items-center gap-2 rounded-md px-1 font-medium hover:bg-inset [&::-webkit-details-marker]:hidden">
        <ChevronRight
          aria-hidden="true"
          className="size-4 text-muted-foreground transition-transform duration-(--duration-state) group-open:rotate-90"
        />
        {label}
        <span className="ml-auto pr-1 text-muted-foreground tabular-nums">{count}</span>
      </summary>
      <div className="scoplen-reveal pr-1 pb-3 pl-7">{children}</div>
    </details>
  );
}

function GeneratedConfigDialog({
  initial,
  finalFocus,
  onClose,
}: {
  initial: { status: OpenSshGeneratedStatus; preview: OpenSshGeneratedPreview };
  finalFocus: RefObject<HTMLButtonElement | null>;
  onClose: () => void;
}) {
  const api = useInventory();
  const { t } = useI18n();
  const [status, setStatus] = useState(initial.status);
  const [preview, setPreview] = useState(initial.preview);
  const [choices, setChoices] = useState(initial.preview.report.choices);
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [generated, setGenerated] = useState<OpenSshGeneratedResult | null>(null);
  const [cleared, setCleared] = useState<OpenSshGeneratedStatus | null>(null);
  const feedback = useRef<HTMLDivElement>(null);
  const refreshButton = useRef<HTMLButtonElement>(null);
  const restoreFocus = useRef(false);
  const complete = generated !== null || cleared !== null;

  useEffect(
    () => () => {
      void api.generatedOpenSshDiscard().catch(() => undefined);
    },
    [api],
  );

  useEffect(() => {
    if (busy || !restoreFocus.current) return;
    restoreFocus.current = false;
    if (error || complete) feedback.current?.focus();
    else refreshButton.current?.focus();
  }, [busy, error, complete]);

  const load = async (next: OpenSshExportChoice[]) => {
    setStale(true);
    const current = await api.generatedOpenSshStatus();
    if (current.status === "error") {
      setError(generatedConfigErrorText(t, current.error));
      return;
    }
    if (current.data.includePath !== status.includePath || !sameDestination(current.data, preview)) {
      setError(t("include.error.contextChanged"));
      return;
    }
    let result = await api.generatedOpenSshPreview(next);
    if (result.status === "error" && result.error.kind === "invalidSelection" && next.length > 0) {
      setError(generatedConfigErrorText(t, result.error));
      result = await api.generatedOpenSshPreview();
    }
    if (result.status === "ok") {
      if (!sameDestination(current.data, result.data)) {
        setError(t("include.error.contextChanged"));
        return;
      }
      setStatus(current.data);
      setPreview(result.data);
      setChoices(result.data.report.choices);
      setStale(false);
    } else setError(generatedConfigErrorText(t, result.error));
  };

  const refresh = async () => {
    if (busy) return;
    restoreFocus.current = true;
    setBusy(true);
    setError(null);
    try {
      await load(choices);
    } catch {
      setError(t("include.error.load"));
    } finally {
      setBusy(false);
    }
  };

  const chooseIdentity = async (profileId: string) => {
    if (busy) return;
    restoreFocus.current = true;
    setBusy(true);
    setError(null);
    try {
      const path = await api.chooseKeyFile();
      if (!path) return;
      const next = [...choices.filter((choice) => choice.profileId !== profileId), { profileId, identityFile: path }];
      setChoices(next);
      await load(next);
    } catch {
      setError(t("include.error.load"));
    } finally {
      setBusy(false);
    }
  };

  const generate = async () => {
    if (busy || stale || complete) return;
    restoreFocus.current = true;
    setBusy(true);
    setError(null);
    setStale(true);
    try {
      const result = await api.generatedOpenSshGenerate(preview.id);
      if (result.status === "ok") setGenerated(result.data);
      else setError(generatedConfigErrorText(t, result.error));
    } catch {
      setError(t("include.error.generate"));
    } finally {
      setBusy(false);
    }
  };

  const clear = async () => {
    if (busy || stale || complete || !confirmClear) return;
    restoreFocus.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await api.generatedOpenSshClear(preview.id);
      if (result.status === "ok") setCleared(result.data);
      else {
        setError(generatedConfigErrorText(t, result.error));
        if (result.error.kind === "clearFailed") {
          const current = await api.generatedOpenSshStatus();
          if (current.status === "ok") setStatus(current.data);
        }
      }
    } catch {
      setError(t("include.error.clear"));
    } finally {
      setConfirmClear(false);
      setStale(true);
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      title={t(confirmClear ? "include.clearTitle" : "include.review")}
      closeLabel={t("export.close")}
      finalFocus={finalFocus}
      onOpenChange={(open) => {
        if (open || busy) return;
        if (confirmClear) setConfirmClear(false);
        else onClose();
      }}
      footer={
        complete ? (
          <Button variant="primary" onClick={onClose}>
            {t("export.done")}
          </Button>
        ) : confirmClear ? (
          <>
            <Button variant="ghost" autoFocus disabled={busy} onClick={() => setConfirmClear(false)}>
              {t("import.cancel")}
            </Button>
            <Button variant="destructive" busy={busy} onClick={() => void clear()}>
              {t("include.clear")}
            </Button>
          </>
        ) : (
          <>
            <IconButton
              label={t("include.clear")}
              className="mr-auto self-center hover:text-attention! focus-visible:text-attention"
              disabled={busy || stale}
              onClick={() => {
                setError(null);
                setConfirmClear(true);
              }}
            >
              <Trash2 aria-hidden="true" className="size-4" />
            </IconButton>
            <Button variant="ghost" autoFocus disabled={busy} onClick={onClose}>
              {t("import.cancel")}
            </Button>
            <Button variant="primary" busy={busy} disabled={stale} onClick={() => void generate()}>
              {t(status.active ? "include.regenerate" : "include.generate")}
            </Button>
          </>
        )
      }
    >
      <div className="flex flex-col gap-4 text-sm">
        {complete || error ? (
          <div ref={feedback} tabIndex={-1} className="space-y-2 outline-none">
            {complete ? (
              <div className="flex flex-col gap-3">
                <p role="status" className="font-medium">
                  {generated ? t("include.generated", { count: generated.hosts }) : t("include.cleared")}
                </p>
                {generated ? <p className="text-muted-foreground">{t("include.instructions")}</p> : null}
                <IncludeLine status={generated?.status ?? cleared!} />
              </div>
            ) : null}
            {error ? (
              <p role="alert" className="m-0 wrap-anywhere text-attention">
                {error}
              </p>
            ) : null}
          </div>
        ) : null}
        {confirmClear ? (
          <p className="m-0">{t("include.clearBody")}</p>
        ) : !complete ? (
          <>
            <div>
              <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium">
                  {t(
                    status.destination.scope === "local" ? "archive.destination.local" : "archive.destination.personal",
                  )}
                </span>
                <span className="text-xs text-muted-foreground tabular-nums">
                  {t("include.trust", { count: preview.report.trustRecords })}
                </span>
                <IconButton
                  ref={refreshButton}
                  label={t("import.refresh")}
                  className="ml-auto"
                  disabled={busy}
                  onClick={() => void refresh()}
                >
                  <RefreshCw aria-hidden="true" className="size-4" />
                </IconButton>
              </div>
              <IncludeLine status={status} />
              <p className="mt-2 text-xs text-muted-foreground">{t("include.secrets")}</p>
            </div>
            {preview.report.entries.length === 0 ? <p className="text-attention">{t("include.empty")}</p> : null}
            <div className="divide-y divide-border">
              <ReviewGroup label={t("include.entries")} count={preview.report.entries.length}>
                <OpenSshEntries entries={preview.report.entries} />
              </ReviewGroup>
              <ReviewGroup label={t("include.skipped")} count={preview.report.skipped.length}>
                <SkippedEntries
                  skipped={preview.report.skipped}
                  choices={choices}
                  busy={busy}
                  onChooseIdentity={chooseIdentity}
                />
              </ReviewGroup>
              <ReviewGroup label={t("include.aliases")} count={preview.aliases.length}>
                <ul className="mt-2 mb-0 list-none space-y-3 p-0">
                  {preview.aliases.map((alias) => (
                    <li key={alias.hostId} className="space-y-1">
                      <p className="break-all font-medium">{alias.hostName}</p>
                      {alias.alias ? (
                        <code className="break-all text-xs select-all">{`ssh ${alias.alias}`}</code>
                      ) : null}
                      {alias.problem ? (
                        <p className="text-muted-foreground">{t(`include.alias.${alias.problem}`)}</p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </ReviewGroup>
            </div>
            {busy ? (
              <p role="status" className="m-0 text-muted-foreground">
                {t("export.working")}
              </p>
            ) : null}
            {stale && !busy ? <p className="m-0 text-attention">{t("import.reviewAgain")}</p> : null}
          </>
        ) : null}
      </div>
    </Dialog>
  );
}

export function generatedConfigErrorText(t: ReturnType<typeof useI18n>["t"], error: OpenSshGeneratedError): string {
  if (error.kind === "writeFailed") {
    return error.directory ? t("include.error.partial", { path: error.directory }) : t("include.error.writeFailed");
  }
  if (error.kind === "clearFailed") return t("include.error.clearFailed", { path: error.directory });
  return t(`include.error.${error.kind}`);
}
