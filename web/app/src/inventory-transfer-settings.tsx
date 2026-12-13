// SPDX-License-Identifier: Apache-2.0
import { Button } from "@scoplen/ui";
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
      <h2 id="inventory-transfer-title" className="ui-display text-lg">
        {t("settings.transfer.title")}
      </h2>
      <p className="mt-2 max-w-lg text-sm text-muted-foreground">{t("settings.transfer.body")}</p>
      <div className="mt-4 flex flex-wrap gap-3">
        <Button
          busy={importing.busy}
          disabled={preparing}
          onClick={() => {
            setError(null);
            setDone(null);
            void importing.start();
          }}
        >
          {t("hosts.importOpenSsh")}
        </Button>
        <Button busy={preparing} disabled={importing.busy} onClick={() => void prepareExport()}>
          {t("hosts.exportOpenSsh")}
        </Button>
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
      <GeneratedConfigSettings />
      <PortableTransferSettings />
    </section>
  );
}
