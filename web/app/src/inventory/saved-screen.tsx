// SPDX-License-Identifier: Apache-2.0
import { renderTerminalSnapshot } from "@scoplen/terminal";
import { Dialog, IconButton } from "@scoplen/ui";
import { Monitor } from "lucide-react";
import { useLayoutEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import { useInventory, type RecentSession } from "./api";

type Preview = "loading" | "failed" | { screen: HTMLPreElement; grid: string };

export function SavedScreenPreview({ session, disabled }: { session: RecentSession; disabled: boolean }) {
  const { t } = useI18n();
  const api = useInventory();
  const trigger = useRef<HTMLButtonElement>(null);
  const request = useRef(0);
  const [preview, setPreview] = useState<Preview | null>(null);
  const title = t("session.output.preview", { host: session.hostName });

  useLayoutEffect(
    () => () => {
      request.current++;
    },
    [api, session.id],
  );

  async function show() {
    const id = ++request.current;
    setPreview("loading");
    try {
      const result = await api.savedOutput(session.id);
      if (request.current !== id) return;
      if (result.status !== "ok") {
        setPreview("failed");
        return;
      }
      const snapshot = result.data.snapshot;
      const screen = await renderTerminalSnapshot(snapshot);
      screen.className = "m-0 min-w-full p-3 font-mono text-sm leading-5 select-text";
      if (request.current === id) setPreview({ screen, grid: `${snapshot.columns} × ${snapshot.rows}` });
    } catch {
      if (request.current === id) setPreview("failed");
    }
  }

  return (
    <>
      <IconButton label={title} ref={trigger} disabled={disabled} aria-haspopup="dialog" onClick={() => void show()}>
        <Monitor aria-hidden="true" className="size-4" />
      </IconButton>
      <Dialog
        open={preview !== null}
        wide
        finalFocus={trigger}
        title={title}
        description={t("session.output.previewHint")}
        closeLabel={t("session.files.preview.close")}
        footer={null}
        onOpenChange={(open) => {
          if (!open) {
            request.current++;
            setPreview(null);
          }
        }}
      >
        {preview === "loading" ? (
          <p role="status" className="m-0 text-sm">
            {t("session.output.previewLoading")}
          </p>
        ) : preview === "failed" ? (
          <p role="alert" className="m-0 text-sm text-attention">
            {t("session.output.unavailable")}
          </p>
        ) : preview ? (
          <>
            <p className="mt-0 mb-2 text-xs text-muted-foreground">
              {preview.grid} · {t("session.output.offline")}
            </p>
            <div
              role="region"
              aria-label={t("session.output")}
              tabIndex={0}
              className="max-h-[48vh] overflow-auto rounded-md"
              ref={(region) => region?.replaceChildren(preview.screen)}
            />
          </>
        ) : null}
      </Dialog>
    </>
  );
}
