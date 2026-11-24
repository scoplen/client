// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field, Select } from "@scoplen/ui";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";
import type {
  SharedVaultRecipientReview,
  SharedVaultReviewError,
  TeamMemberPageView,
  TeamSummary,
} from "./ipc/bindings";

export function TeamSharedFolders({ team, onClose }: { team: TeamSummary; onClose: () => void }) {
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [folders, setFolders] = useState<string[] | null>(null);
  const [members, setMembers] = useState<TeamMemberPageView | null>(null);
  const [folder, setFolder] = useState("");
  const [member, setMember] = useState("");
  const [review, setReview] = useState<SharedVaultRecipientReview | null>(null);
  const [proof, setProof] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [issue, setIssue] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [auditOrigin, setAuditOrigin] = useState("");
  const [auditKey, setAuditKey] = useState("");
  const [auditResult, setAuditResult] = useState<SharedVaultReviewError | "saved" | null>(null);
  const folderField = useId();
  const memberField = useId();
  const owner = useRef<symbol | null>(null);

  const run = useCallback(async (action: (current: () => boolean) => Promise<void>) => {
    if (owner.current) return;
    const token = Symbol();
    const current = () => owner.current === token;
    owner.current = token;
    setIssue(null);
    setBusy(true);
    try {
      await action(current);
    } catch {
      if (current()) setIssue("unavailable");
    } finally {
      if (current()) {
        owner.current = null;
        setBusy(false);
      }
    }
  }, []);

  const loadMembers = useCallback(
    async (cursor: string | null, current: () => boolean) => {
      const result = await commands.teamMembers(team.id, cursor);
      if (!current()) return;
      if (result.status === "error") {
        setIssue(result.error);
        return;
      }
      setMembers((previous) => ({
        ...result.data,
        items: cursor ? [...(previous?.items ?? []), ...result.data.items] : result.data.items,
      }));
    },
    [commands, team.id],
  );

  const load = useCallback(
    () =>
      run(async (current) => {
        setReview(null);
        setProof("");
        setConfirmed(false);
        setMembers(null);
        setMember("");
        setFolder("");
        setAuditOrigin("");
        setAuditKey("");
        setAuditResult(null);
        const result = await commands.sharedVaultsForReview(team.id);
        if (!current()) return;
        if (result.status === "error") {
          setFolders(null);
          setIssue(result.error);
          return;
        }
        setFolders(result.data);
        if (result.data.length === 1 && result.data[0]) setFolder(result.data[0]);
        if (result.data.length) await loadMembers(null, current);
      }),
    [commands, loadMembers, run, team.id],
  );

  useEffect(() => {
    void load();
    return () => {
      owner.current = null;
    };
  }, [load]);

  const clearReview = () => {
    setReview(null);
    setProof("");
    setIssue(null);
    setConfirmed(false);
  };
  const confirmAuditKey = () => {
    if (!auditOrigin || auditKey.length !== 64) return;
    void run(async (current) => {
      setAuditResult(null);
      const result = await commands.confirmSharedVaultDeploymentKey(auditOrigin, auditKey);
      if (!current()) return;
      setAuditResult(result.status === "error" ? result.error : "saved");
      if (result.status === "ok") setAuditKey("");
    });
  };
  const prepare = () => {
    if (!folder || !member) return;
    void run(async (current) => {
      clearReview();
      const result = await commands.prepareSharedVaultRecipientReview(team.id, folder, member);
      if (!current()) return;
      if (result.status === "error") setIssue(result.error);
      else setReview(result.data);
    });
  };
  const confirm = () => {
    if (!review || !proof.trim()) return;
    void run(async (current) => {
      const result = await commands.confirmSharedVaultRecipientReview(team.id, folder, member, review.reviewId, proof);
      if (!current()) return;
      if (result.status === "error") {
        if (result.error === "reviewChanged" || result.error === "notAllowed") clearReview();
        setIssue(result.error);
      } else {
        clearReview();
        setConfirmed(true);
      }
    });
  };

  const activeMembers = members?.items.filter((item) => item.status === "active" && !item.isSelf) ?? [];
  const errorKey =
    issue === "reviewChanged"
      ? "teams.sharedFolders.changed"
      : issue === "notAllowed"
        ? "teams.sharedFolders.denied"
        : issue === "trustMismatch"
          ? "teams.sharedFolders.mismatch"
          : "teams.sharedFolders.failed";
  return (
    <Dialog
      open
      title={t("teams.sharedFolders.title")}
      description={team.name}
      closeLabel={t("teams.sharedFolders.close")}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      footer={<Button onClick={onClose}>{t("teams.sharedFolders.close")}</Button>}
    >
      <div className="flex min-w-0 flex-col gap-4" aria-busy={busy}>
        {busy ? <p role="status">{t("teams.sharedFolders.loading")}</p> : null}
        {issue ? (
          <p role="alert" className="text-sm text-attention">
            {t(errorKey)}
          </p>
        ) : null}
        {(!folders || (folders.length > 0 && !members)) && !busy ? (
          <Button className="self-start" variant="secondary" onClick={() => void load()}>
            {t("teams.sharedFolders.reload")}
          </Button>
        ) : null}
        {folders?.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("teams.sharedFolders.empty")}</p>
        ) : null}
        {folders?.length ? (
          <>
            {folders.length > 1 ? (
              <div className="flex min-w-0 flex-col gap-1.5">
                <label htmlFor={folderField} className="text-sm font-medium">
                  {t("teams.sharedFolders.folder")}
                </label>
                <Select
                  id={folderField}
                  label={t("teams.sharedFolders.folder")}
                  size="field"
                  value={folder}
                  options={[
                    { value: "", label: t("teams.sharedFolders.chooseFolder"), disabled: true },
                    ...folders.map((id) => ({ value: id, label: id })),
                  ]}
                  disabled={busy}
                  onValueChange={(next) => {
                    setFolder(next);
                    clearReview();
                  }}
                />
              </div>
            ) : null}
            <div className="flex min-w-0 flex-col gap-1.5">
              <label htmlFor={memberField} className="text-sm font-medium">
                {t("teams.sharedFolders.member")}
              </label>
              <Select
                id={memberField}
                label={t("teams.sharedFolders.member")}
                size="field"
                value={member}
                options={[
                  { value: "", label: t("teams.sharedFolders.chooseMember"), disabled: true },
                  ...activeMembers.map((item) => ({ value: item.id, label: item.username })),
                ]}
                disabled={busy || !activeMembers.length}
                onValueChange={(next) => {
                  setMember(next);
                  clearReview();
                }}
              />
            </div>
            {members && !activeMembers.length && !members.nextCursor ? (
              <p className="text-sm text-muted-foreground">{t("teams.sharedFolders.noMembers")}</p>
            ) : null}
            {members?.nextCursor ? (
              <Button
                className="self-start"
                variant="secondary"
                disabled={busy}
                onClick={() => void run((current) => loadMembers(members.nextCursor, current))}
              >
                {t("teams.sharedFolders.moreMembers")}
              </Button>
            ) : null}
            {!review && !confirmed ? (
              <Button
                className="self-start"
                variant="secondary"
                disabled={busy || !folder || !member}
                onClick={prepare}
              >
                {t("teams.sharedFolders.prepare")}
              </Button>
            ) : null}
            {review ? (
              <form
                className="flex min-w-0 flex-col gap-3 border-t border-border pt-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  confirm();
                }}
              >
                <p className="text-sm font-medium">{t("teams.sharedFolders.number")}</p>
                <p className="select-text font-mono text-sm tabular-nums [overflow-wrap:anywhere]">
                  {review.safetyNumber.match(/.{5}/g)?.join(" ")}
                </p>
                <Field
                  label={t("teams.sharedFolders.comparison")}
                  hint={t("teams.sharedFolders.hint")}
                  value={proof}
                  maxLength={160}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy}
                  onChange={(event) => setProof(event.currentTarget.value)}
                />
                <Button className="self-start" type="submit" disabled={busy || !proof.trim()}>
                  {t("teams.sharedFolders.confirm")}
                </Button>
              </form>
            ) : null}
            {confirmed ? <p role="status">{t("teams.sharedFolders.saved")}</p> : null}
          </>
        ) : null}
        <details className="border-t border-border pt-4">
          <summary className="cursor-pointer text-sm font-medium">{t("teams.sharedFolders.auditTitle")}</summary>
          <form
            className="mt-3 flex min-w-0 flex-col gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              confirmAuditKey();
            }}
          >
            <Field
              label={t("teams.sharedFolders.auditOrigin")}
              hint={t("teams.sharedFolders.auditHint")}
              value={auditOrigin}
              maxLength={2048}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
              onChange={(event) => {
                setAuditOrigin(event.currentTarget.value);
                setAuditResult(null);
              }}
            />
            <Field
              label={t("teams.sharedFolders.auditKey")}
              value={auditKey}
              maxLength={128}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
              onChange={(event) => {
                setAuditKey(event.currentTarget.value);
                setAuditResult(null);
              }}
            />
            {auditResult === "saved" ? <p role="status">{t("teams.sharedFolders.auditSaved")}</p> : null}
            {auditResult && auditResult !== "saved" ? (
              <p role="alert" className="text-sm text-attention">
                {t(
                  auditResult === "trustMismatch"
                    ? "teams.sharedFolders.auditMismatch"
                    : auditResult === "invalidEvidence"
                      ? "teams.sharedFolders.auditInvalid"
                      : "teams.sharedFolders.auditFailed",
                )}
              </p>
            ) : null}
            <Button className="self-start" type="submit" disabled={busy || !auditOrigin || auditKey.length !== 64}>
              {t("teams.sharedFolders.auditConfirm")}
            </Button>
          </form>
        </details>
      </div>
    </Dialog>
  );
}
