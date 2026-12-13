// SPDX-License-Identifier: Apache-2.0
import { Button, Field } from "@scoplen/ui";
import { useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { QuickConnectError, QuickConnectTarget } from "../ipc/bindings";
import { useInventory } from "./api";

export const invalidQuickConnectText = (text: string) => /\p{Cc}/u.test(text);

export function QuickConnectForm({ onReview }: { onReview: (target: QuickConnectTarget) => void }) {
  const { t } = useI18n();
  const api = useInventory();
  const [value, setValue] = useState("");
  const [error, setError] = useState<QuickConnectError | "unavailable" | null>(null);
  const [busy, setBusy] = useState(false);
  const parsing = useRef(false);

  const review = async () => {
    if (parsing.current || error === "invalidText" || !value.trim()) return;
    parsing.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await api.parseQuickConnect(value);
      if (result.status === "ok") onReview(result.data);
      else setError(result.error);
    } catch {
      setError("unavailable");
    } finally {
      parsing.current = false;
      setBusy(false);
    }
  };

  return (
    <form
      className="w-full text-left"
      onSubmit={(event) => {
        event.preventDefault();
        void review();
      }}
    >
      <div className="flex flex-wrap items-start gap-x-2 gap-y-3">
        <Field
          label={t("quick.label")}
          placeholder="ssh -p 2222 ops@server.example"
          className="min-w-0 flex-[1_1_15rem] [&_input]:font-mono"
          value={value}
          error={error ? t(`quick.error.${error}`) : undefined}
          readOnly={busy}
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          onChange={(event) => {
            setValue(event.target.value);
            setError(null);
          }}
          onPaste={(event) => {
            if (!invalidQuickConnectText(event.clipboardData.getData("text/plain"))) return;
            event.preventDefault();
            setError("invalidText");
          }}
        />
        <Button
          variant="primary"
          type="submit"
          busy={busy}
          disabled={!value.trim() || error === "invalidText"}
          className="mt-6 h-10 shrink-0"
        >
          {t("quick.review")}
        </Button>
      </div>
    </form>
  );
}
