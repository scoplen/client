// SPDX-License-Identifier: Apache-2.0
import { Button } from "@scoplen/ui";
import { FileInput, FileOutput } from "lucide-react";
import { useState } from "react";
import { useI18n } from "./i18n";
import { useInventory, type OpenSshExportPreview } from "./inventory/api";
import { OpenSshExportDialog, openSshExportErrorText } from "./inventory/openssh-export";
import { useOpenSshImport } from "./inventory/openssh-import";
import { PortableTransferSettings } from "./inventory/portable-transfer";
import { GeneratedConfigSettings } from "./inventory/generated-config";

/** Reviewed inventory migration for the current Local or Account profile. */
export function InventoryTransferSettings() {
  const { t } = useI18n();
  const api = useInventory();
  const [exportPreview, setExportPreview] = useState<OpenSshExportPreview | null>(null);
  const [preparing, setPreparing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const importing = useOpenSshImport(setDone);

  const prepareExport = async () => {
    if (preparing || importing.busy) return;
    setPreparing(true);
    setError(null);
    setDone(null);
    try {
      const result = await api.previewOpenSshExport();
      if (result.status === "ok") setExportPreview(result.data);
      else setError(openSshExportErrorText(t, result.error));
    } catch {
      setError(t("export.error.preview"));
    } finally {
      setPreparing(false);
    }
  };

  return (
    <section aria-labelledby="inventory-transfer-title" className="mt-8 border-t border-border pt-8">
      <h2 id="inventory-transfer-title" className="sr-only">
        {t("settings.transfer.title")}
      </h2>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="ui-display text-lg">{t("settings.transfer.openSsh")}</h3>
        <div className="flex flex-wrap gap-2">
          <GeneratedConfigSettings />
          <Button
            aria-label={t("hosts.importOpenSsh")}
            className="gap-1.5 px-3!"
            busy={importing.busy}
            disabled={preparing}
            onClick={() => {
              setError(null);
              setDone(null);
              void importing.start();
            }}
          >
            <FileInput aria-hidden="true" className="size-4" /> {t("settings.transfer.import")}
          </Button>
          <Button
            aria-label={t("hosts.exportOpenSsh")}
            className="gap-1.5 px-3!"
            busy={preparing}
            disabled={importing.busy}
            onClick={() => void prepareExport()}
          >
            <FileOutput aria-hidden="true" className="size-4" /> {t("settings.transfer.export")}
          </Button>
        </div>
      </div>
      {error || importing.error ? (
        <p role="alert" className="mt-3 text-sm text-attention">
          {error ?? importing.error}
        </p>
      ) : null}
      {done ? (
        <p role="status" className="mt-3 text-sm text-muted-foreground">
          {done}
        </p>
      ) : null}
      {importing.dialog}
      {exportPreview ? <OpenSshExportDialog initial={exportPreview} onClose={() => setExportPreview(null)} /> : null}
      <PortableTransferSettings />
    </section>
  );
}
