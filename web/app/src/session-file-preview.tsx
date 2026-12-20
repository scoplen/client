// SPDX-License-Identifier: Apache-2.0
import { useProfileCommands } from "./account-profiles";
import { Button, Dialog } from "@scoplen/ui";
import { Download } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ComponentProps } from "react";
import { useI18n } from "./i18n";
import { type RemoteFileEntry, type RemoteTextPreview, type RemoteTextPreviewIssue } from "./ipc/bindings";
import { isAbsoluteFilePath, SessionFileComparison, type ComparisonPeers } from "./session-file-comparison";
import { PreviewText } from "./preview-text";

type PreviewState =
  | { kind: "loading" }
  | { kind: "ready"; preview: RemoteTextPreview }
  | { kind: "error"; issue: RemoteTextPreviewIssue };

/** Only this mounted dialog retains text from one explicit request. */
export function SessionFilePreview({
  sessionId,
  transportId,
  connectionLabel,
  entry,
  onClose,
  comparison,
  finalFocus,
  onDownload,
  downloadDisabled,
}: {
  sessionId: string;
  transportId: string;
  connectionLabel: string;
  entry: Pick<RemoteFileEntry, "path" | "name">;
  onClose: () => void;
  comparison?: ComparisonPeers;
  finalFocus?: ComponentProps<typeof Dialog>["finalFocus"];
  onDownload?: () => void;
  downloadDisabled?: boolean;
}) {
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [open, setOpen] = useState(true);
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<PreviewState>({ kind: "loading" });
  const [comparing, setComparing] = useState(false);
  const compareButton = useRef<HTMLButtonElement>(null);
  const operation = useRef<string | null>(null);
  const pendingCancellation = useRef<Promise<unknown>>(Promise.resolve());
  const closing = useRef(false);

  const cancel = useCallback(() => {
    const id = operation.current;
    operation.current = null;
    if (id)
      pendingCancellation.current = commands
        .sessionCancelFileOperation(sessionId, transportId, id)
        .catch(() => undefined);
    return pendingCancellation.current;
  }, [sessionId, transportId, commands]);

  useEffect(() => {
    let current = true;
    void (async () => {
      await pendingCancellation.current;
      if (!current || closing.current) return;
      setState({ kind: "loading" });
      const id = crypto.randomUUID();
      operation.current = id;
      try {
        const result = await commands.sessionPreviewFile(sessionId, transportId, id, entry.path);
        if (!current || operation.current !== id) return;
        setState(
          result.status === "ok" ? { kind: "ready", preview: result.data } : { kind: "error", issue: result.error },
        );
      } catch {
        if (current && operation.current === id) setState({ kind: "error", issue: "failed" });
      } finally {
        if (operation.current === id) operation.current = null;
      }
    })();
    return () => {
      current = false;
      void cancel();
    };
  }, [sessionId, transportId, entry.path, attempt, cancel, commands]);

  const close = () => {
    if (closing.current) return;
    closing.current = true;
    setState({ kind: "loading" });
    setOpen(false);
    void cancel().finally(onClose);
  };

  const path = state.kind === "ready" ? (state.preview.comparisonPath ?? entry.path) : entry.path;
  const canCompare = state.kind === "ready" && comparison && isAbsoluteFilePath(path);
  const downloadable =
    state.kind === "ready" || (state.kind === "error" && (state.issue === "tooLarge" || state.issue === "notText"));
  return (
    <Dialog
      open={open}
      wide
      finalFocus={finalFocus}
      onOpenChange={(next) => {
        if (!next) close();
      }}
      title={t("session.files.preview.title", { name: entry.name })}
      description={connectionLabel}
      closeLabel={t("session.files.preview.close")}
      footer={
        <>
          {canCompare ? (
            <Button ref={compareButton} variant="secondary" onClick={() => setComparing(true)}>
              {t("compare.title")}
            </Button>
          ) : null}
          {state.kind === "error" ? (
            <Button variant="ghost" onClick={() => setAttempt((value) => value + 1)}>
              {t("session.files.retry")}
            </Button>
          ) : null}
          {downloadable && onDownload ? (
            <Button
              variant="primary"
              aria-label={t("session.files.download", { name: entry.name })}
              className="min-w-0 max-w-full gap-1.5"
              disabled={downloadDisabled}
              onClick={() => {
                onDownload();
                close();
              }}
            >
              <Download aria-hidden="true" className="size-4 shrink-0" />
              {t("session.transfers.direction.download")}
            </Button>
          ) : null}
        </>
      }
    >
      {state.kind === "loading" ? (
        <p role="status" className="m-0 text-sm">
          {t("session.files.preview.loading")}
        </p>
      ) : null}
      {state.kind === "error" ? (
        <div role="alert" className="text-sm text-attention">
          <p className="m-0">{t(`session.files.preview.issue.${state.issue}`)}</p>
        </div>
      ) : null}
      {state.kind === "ready" ? (
        <>
          <p className="mt-0 mb-3 text-xs text-muted-foreground">
            {t("session.files.preview.bytes", { bytes: state.preview.sizeBytes })}
          </p>
          {comparison && !canCompare ? (
            <p className="text-sm text-muted-foreground">{t("compare.unresolved")}</p>
          ) : null}
          {state.preview.text === "" ? (
            <p role="status" className="m-0 text-sm">
              {t("session.files.preview.empty")}
            </p>
          ) : (
            <PreviewText text={state.preview.text} />
          )}
        </>
      ) : null}
      {comparing && canCompare && comparison ? (
        <SessionFileComparison
          {...comparison}
          path={path}
          finalFocus={compareButton}
          onClose={() => {
            setComparing(false);
            window.requestAnimationFrame(() => compareButton.current?.focus());
          }}
        />
      ) : null}
    </Dialog>
  );
}
