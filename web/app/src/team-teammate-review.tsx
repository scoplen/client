// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field } from "@scoplen/ui";
import { useEffect, useRef, useState } from "react";
import { useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";
import type { TeamSummary, TeammateKeyReviewView } from "./ipc/bindings";

export function TeamTeammateReview({ team, onClose }: { team: TeamSummary; onClose: () => void }) {
  const commands = useProfileCommands();
  const { locale, t } = useI18n();
  const [ownId, setOwnId] = useState<string | null>(null);
  const [peerId, setPeerId] = useState("");
  const [review, setReview] = useState<TeammateKeyReviewView | null>(null);
  const [number, setNumber] = useState("");
  const [scanned, setScanned] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [issue, setIssue] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const operation = useRef<symbol | null>(null);
  const comparisonHeading = useRef<HTMLParagraphElement>(null);
  const completion = useRef<HTMLParagraphElement>(null);
  useEffect(
    () => () => {
      operation.current = null;
    },
    [],
  );
  useEffect(() => {
    if (review) comparisonHeading.current?.focus();
    if (saved) completion.current?.focus();
  }, [review, saved]);

  async function run(action: (current: () => boolean) => Promise<void>) {
    if (operation.current) return;
    const token = Symbol();
    const current = () => operation.current === token;
    operation.current = token;
    setBusy(true);
    setIssue(null);
    try {
      await action(current);
    } catch {
      if (current()) setIssue("unavailable");
    } finally {
      if (current()) {
        operation.current = null;
        setBusy(false);
      }
    }
  }

  function clearReview() {
    setReview(null);
    setNumber("");
    setScanned(null);
    setSaved(false);
  }

  function showOwnId() {
    void run(async (current) => {
      const response = await commands.teamSettings(team.id);
      if (!current()) return;
      if (response.status === "ok") setOwnId(response.data.membershipId);
      else setIssue("unavailable");
    });
  }

  function prepare() {
    const membership = peerId.trim();
    if (!membership) return;
    void run(async (current) => {
      clearReview();
      const response = await commands.prepareTeammateKeyReview(team.id, membership);
      if (!current()) return;
      if (response.status === "ok") setReview(response.data);
      else setIssue(response.error);
    });
  }

  function scan() {
    void run(async (current) => {
      setScanned(null);
      const response = await commands.chooseTeammateSafetyQr(locale === "zh-Hans" ? "zh-Hans" : "en");
      if (!current()) return;
      if (response.status === "error") setIssue(response.error);
      else if (response.data) {
        setScanned(response.data);
        setNumber("");
      }
    });
  }

  function confirm() {
    const proof = scanned ?? number.trim();
    if (!review || !proof) return;
    void run(async (current) => {
      const response = await commands.confirmTeammateKeyReview(team.id, peerId.trim(), review.reviewId, proof);
      if (!current()) return;
      if (response.status === "ok") {
        clearReview();
        setSaved(true);
      } else {
        if (response.error === "reviewChanged" || response.error === "notAllowed") clearReview();
        setIssue(response.error);
      }
    });
  }

  const errorKey =
    issue === "reviewChanged"
      ? "teams.teammateReview.changed"
      : issue === "notAllowed"
        ? "teams.teammateReview.denied"
        : issue === "trustMismatch"
          ? "teams.teammateReview.mismatch"
          : issue === "invalidEvidence"
            ? "teams.teammateReview.invalid"
            : issue === "invalidImage" || issue === "fileUnavailable"
              ? "teams.teammateReview.imageFailed"
              : "teams.teammateReview.failed";

  return (
    <Dialog
      open
      title={t("teams.teammateReview.title")}
      description={review ? `${team.name} · ${peerId.trim()}` : team.name}
      closeLabel={t("teams.teammateReview.close")}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      footer={
        review ? (
          <>
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => {
                clearReview();
                setIssue(null);
              }}
            >
              {t("teams.teammateReview.changePeer")}
            </Button>
            <Button disabled={busy || (!number.trim() && !scanned)} onClick={confirm}>
              {t("teams.teammateReview.confirm")}
            </Button>
          </>
        ) : saved ? (
          <Button onClick={onClose}>{t("teams.teammateReview.close")}</Button>
        ) : (
          <Button disabled={busy || !peerId.trim()} onClick={prepare}>
            {t("teams.teammateReview.prepare")}
          </Button>
        )
      }
    >
      <div className="flex min-w-0 flex-col gap-4" aria-busy={busy}>
        {!review && !saved ? (
          <>
            <p className="text-sm text-muted-foreground">{t("teams.teammateReview.instructions")}</p>
            {ownId ? (
              <div>
                <p className="text-sm font-medium">{t("teams.teammateReview.ownId")}</p>
                <p className="select-text font-mono text-sm [overflow-wrap:anywhere]">{ownId}</p>
              </div>
            ) : (
              <Button className="self-start" variant="secondary" disabled={busy} onClick={showOwnId}>
                {t("teams.teammateReview.showId")}
              </Button>
            )}
            <Field
              label={t("teams.teammateReview.peerId")}
              value={peerId}
              onChange={(event) => {
                setPeerId(event.target.value);
                setIssue(null);
              }}
              autoComplete="off"
              spellCheck={false}
              maxLength={40}
              disabled={busy}
            />
          </>
        ) : null}
        {busy ? <p role="status">{t("teams.teammateReview.loading")}</p> : null}
        {issue ? (
          <p role="alert" className="text-sm text-attention">
            {t(errorKey)}
          </p>
        ) : null}
        {review ? (
          <div className="flex min-w-0 flex-col gap-3">
            <div>
              <p ref={comparisonHeading} tabIndex={-1} className="text-sm font-medium">
                {t("teams.sharedFolders.number")}
              </p>
              <p className="select-text font-mono text-sm tabular-nums [overflow-wrap:anywhere]">
                {review.safetyNumber.match(/.{5}/g)?.join(" ")}
              </p>
            </div>
            <img
              alt={t("teams.teammateReview.qr")}
              src={review.qrImage}
              width={198}
              height={198}
              className="max-w-full self-start [image-rendering:pixelated]"
            />
            <p className="text-sm text-muted-foreground">{t("teams.teammateReview.compare")}</p>
            <Field
              label={t("teams.teammateReview.peerNumber")}
              value={number}
              onChange={(event) => {
                setNumber(event.target.value);
                setScanned(null);
                setIssue(null);
              }}
              inputMode="numeric"
              autoComplete="off"
              maxLength={90}
              disabled={busy}
            />
            <Button variant="secondary" className="self-start" disabled={busy} onClick={scan}>
              {t("teams.teammateReview.scan")}
            </Button>
            {scanned ? <p role="status">{t("teams.teammateReview.scanned")}</p> : null}
          </div>
        ) : null}
        {saved ? (
          <p ref={completion} role="status" tabIndex={-1}>
            {t("teams.sharedFolders.saved")}
          </p>
        ) : null}
      </div>
    </Dialog>
  );
}
