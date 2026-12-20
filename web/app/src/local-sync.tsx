// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Checkbox } from "@scoplen/ui";
import { useCallback, useEffect, useState } from "react";
import { useProfile, useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";
import type { LocalSyncReview, LocalSyncItem, PersonalInventoryError } from "./ipc/bindings";

function selectItems(items: LocalSyncItem[], current: Set<string>, id: string, checked: boolean) {
  const next = new Set(current);
  const byId = new Map(items.map((row) => [row.id, row]));
  if (checked) {
    const stack = [id];
    while (stack.length) {
      const key = stack.pop()!;
      if (next.has(key)) continue;
      const row = byId.get(key);
      if (!row || row.issue || (row.trust && key !== id)) continue;
      next.add(key);
      stack.push(...row.requires);
    }
  } else {
    next.delete(id);
    let changed;
    do {
      changed = false;
      for (const row of items) {
        if (next.has(row.id) && row.requires.some((ref) => !next.has(ref))) {
          next.delete(row.id);
          changed = true;
        }
      }
    } while (changed);
  }
  return next;
}

export function LocalSync({ automatic = false }: { automatic?: boolean }) {
  const profile = useProfile();
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [review, setReview] = useState<LocalSyncReview | null>(null);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState(new Set<string>());
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState<PersonalInventoryError | null>(null);
  const [copied, setCopied] = useState<number | null>(null);
  const [empty, setEmpty] = useState(false);
  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    setCopied(null);
    setEmpty(false);
    setConsent(false);
    try {
      const result = await commands.reviewLocalSync();
      if (result.status === "error") {
        setError(result.error);
        return;
      }
      const entries = result.data.items;
      if (!entries.length || entries.every((row) => row.issue === "alreadyCopied")) {
        if (!automatic) setEmpty(true);
        return;
      }
      setChecked(new Set(entries.filter((row) => !row.issue && !row.trust).map((row) => row.id)));
      setReview(result.data);
    } catch {
      setError("storage");
    } finally {
      setBusy(false);
    }
  }, [commands, automatic]);
  useEffect(() => {
    if (!automatic || !profile?.offerLocal) return;
    const timer = window.setTimeout(() => void load(), 0);
    return () => window.clearTimeout(timer);
  }, [automatic, load, profile?.offerLocal]);
  const selected = review?.items.filter((item) => checked.has(item.id)) ?? [];
  const secrets = selected.filter((row) => row.sharedSecret || row.softwareKey).length;
  const blocked = selected.some((row) => row.requires.some((key) => !checked.has(key)));
  const apply = async () => {
    if (!review || busy || !selected.length || blocked || (secrets && !consent)) return;
    setBusy(true);
    try {
      const result = await commands.applyLocalSync(
        review.token,
        selected.map((row) => row.id),
        selected.filter((row) => row.trust).map((row) => row.id),
        selected.filter((row) => row.sharedSecret || row.softwareKey).map((row) => row.id),
      );
      if (result.status === "error") {
        setError(result.error);
        return;
      }
      setCopied(result.data);
    } catch {
      setError("storage");
    } finally {
      setBusy(false);
      setReview(null);
    }
  };
  const close = () => {
    if (!busy) {
      setReview(null);
      setError(null);
      setCopied(null);
    }
  };
  if (!profile?.snapshot.selected) return null;
  return (
    <>
      {!automatic && (
        <div className="mt-4">
          <Button onClick={() => void load()} disabled={busy}>
            {t("sync.import")}
          </Button>
          {empty ? (
            <p role="status" className="mt-2 text-sm">
              {t("sync.empty")}
            </p>
          ) : null}
        </div>
      )}
      <Dialog
        open={!!review || !!error || copied !== null}
        onOpenChange={(open) => {
          if (!open) close();
        }}
        title={t(copied !== null ? "sync.queued" : "sync.review")}
        closeLabel={t("sync.close")}
        footer={
          <>
            <Button disabled={busy} onClick={close}>
              {t(review ? "sync.skip" : "sync.close")}
            </Button>
            {error ? (
              <Button variant="primary" disabled={busy} onClick={() => void load()}>
                {t("accounts.reload")}
              </Button>
            ) : null}
            {review ? (
              <Button
                variant="primary"
                disabled={busy || !selected.length || blocked || (secrets > 0 && !consent)}
                onClick={() => void apply()}
              >
                {t("sync.copy", { count: selected.length })}
              </Button>
            ) : null}
          </>
        }
      >
        {error ? (
          <p role="alert" className="text-sm text-attention">
            {t(`settings.personal.inventory.error.${error}`)}
          </p>
        ) : null}
        {copied !== null ? (
          <p role="status" className="text-sm">
            {t("sync.done", { count: copied })}
          </p>
        ) : null}
        {review ? (
          <div className="grid gap-3 text-sm" aria-busy={busy}>
            <p className="break-all font-medium">
              {review.origin}
              <span className="block font-mono text-xs text-muted-foreground">{review.accountId}</span>
            </p>
            <p className="text-xs text-muted-foreground">{t("sync.kept")}</p>
            <p className="text-sm font-medium">
              {t("sync.counts", {
                hostCount: selected.filter((row) => row.category === "host").length,
                groups: selected.filter((row) => row.category === "group").length,
                credentials: selected.filter((row) => row.category === "credential").length,
                keys: selected.filter((row) => row.softwareKey).length,
              })}
            </p>
            {review.items.some((row) => row.deviceBound) ? <p className="text-attention">{t("sync.device")}</p> : null}
            <details>
              <summary className="cursor-pointer font-medium">
                {t("sync.items", { count: review.items.length })}
              </summary>
              <div className="grid max-h-56 gap-2 overflow-y-auto">
                {review.items.map((row) => (
                  <label key={row.id} className="flex items-start gap-2 py-1">
                    <Checkbox
                      className="mt-1"
                      disabled={busy || !!row.issue}
                      checked={checked.has(row.id)}
                      onChange={(e) => {
                        setChecked(selectItems(review.items, checked, row.id, e.currentTarget.checked));
                        setConsent(false);
                      }}
                    />
                    <span className="min-w-0 wrap-anywhere">
                      {row.name || row.id} · {t(`settings.personal.inventory.category.${row.category}`)}
                      {row.sharedSecret ? " · " + t("sync.secret") : null}
                      {row.deviceBound ? " · " + t("sync.device") : null}
                      {row.trust ? (
                        <span className="block font-mono text-xs">
                          {row.trust.isCa ? "CA · " : ""}
                          {row.trust.revoked ? t("sync.revoked") + " · " : ""}
                          {row.trust.algorithm} · {row.trust.fingerprint}
                        </span>
                      ) : null}
                      {row.issue ? (
                        <span className="block text-muted-foreground">{t(`sync.issue.${row.issue}`)}</span>
                      ) : null}
                    </span>
                  </label>
                ))}
              </div>
            </details>
            {review.items.some((row) => row.issue || row.trust || row.requires.length) ? (
              <details className="text-xs text-muted-foreground">
                <summary className="cursor-pointer font-medium text-foreground">{t("sync.rules")}</summary>
                <div className="mt-2 grid gap-1.5">
                  <p>{t("sync.dependencies")}</p>
                  <p>{t("sync.exclusions")}</p>
                </div>
              </details>
            ) : null}
            {blocked ? (
              <p role="alert" className="text-attention">
                {t("sync.blocked")}
              </p>
            ) : null}
            {secrets > 0 ? (
              <label className="flex items-start gap-2">
                <Checkbox
                  disabled={busy}
                  className="mt-1"
                  checked={consent}
                  onChange={(e) => setConsent(e.currentTarget.checked)}
                />
                {t("sync.consent", { count: secrets })}
              </label>
            ) : null}
          </div>
        ) : null}
      </Dialog>
    </>
  );
}
