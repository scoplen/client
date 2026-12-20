// SPDX-License-Identifier: Apache-2.0
import { Button, Field } from "@scoplen/ui";
import { useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { QuickConnectError, QuickConnectTarget } from "../ipc/bindings";
import { useInventory } from "./api";

// Reject sensitive paste before either entry point can echo it into search results.
// The core remains responsible for parsing the destination and validating every field.
export function quickConnectInputIssue(text: string) {
  if (/[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(text)) return "invalidText";
  const trimmed = text.trim();
  const scheme = trimmed.indexOf("://");
  const target = scheme < 0 ? trimmed : trimmed.slice(scheme + 3);
  const at = target.lastIndexOf("@");
  if (at >= 0 && /[:%@]/.test(target.slice(0, at))) return "unsafeLink";
  if (scheme >= 0 && /[/?#\\%]/.test(target)) return "unsafeLink";
  return null;
}

export function quickConnectParseIssue(text: string, error: QuickConnectError) {
  return error === "invalidPort" && !/^ssh +-p /.test(text.trim()) ? "endpointPort" : error;
}

export function QuickConnectForm({ onReview }: { onReview: (target: QuickConnectTarget) => void }) {
  const { t } = useI18n();
  const api = useInventory();
  const [value, setValue] = useState("");
  const [error, setError] = useState<QuickConnectError | "unavailable" | "unsafeLink" | "endpointPort" | null>(null);
  const blocked = error === "invalidText" || error === "unsafeLink";
  const [busy, setBusy] = useState(false);
  const parsing = useRef(false);

  const review = async () => {
    if (parsing.current || blocked || !value.trim()) return;
    parsing.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await api.parseQuickConnect(value);
      if (result.status === "ok") onReview(result.data);
      else setError(quickConnectParseIssue(value, result.error));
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
          placeholder="ssh://ops@server.example:2222"
          className="min-w-0 flex-[1_1_15rem] [&_input]:font-mono"
          value={value}
          error={error ? t(`quick.error.${error}`) : undefined}
          readOnly={busy}
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          onChange={(event) => {
            const issue = quickConnectInputIssue(event.target.value);
            setValue(issue ? "" : event.target.value);
            setError(issue);
          }}
          onPaste={(event) => {
            const issue = quickConnectInputIssue(event.clipboardData.getData("text/plain"));
            if (!issue) return;
            event.preventDefault();
            setError(issue);
          }}
        />
        <Button
          variant="primary"
          type="submit"
          busy={busy}
          disabled={!value.trim() || blocked}
          className="mt-6 h-10 shrink-0"
        >
          {t("quick.review")}
        </Button>
      </div>
    </form>
  );
}
