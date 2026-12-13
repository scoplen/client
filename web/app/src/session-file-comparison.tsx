// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog } from "@scoplen/ui";
import { useLayoutEffect, useRef, useState, type ComponentProps } from "react";
import { useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";
import type { ComparedBlock, FileComparison, FileComparisonError, FileComparisonPeer } from "./ipc/bindings";

export interface ComparisonPeer extends FileComparisonPeer {
  hostId: string;
  host: string;
  endpoint: string;
  route: string;
}

export interface ComparisonPeers {
  source: ComparisonPeer;
  peers: ComparisonPeer[];
}

const peerKey = (peer: ComparisonPeer) => `${peer.sessionId}/${peer.transportId}`;

export const isAbsoluteFilePath = (path: number[]) =>
  path.length > 1 && path.length <= 4096 && path[0] === 47 && path.at(-1) !== 47 && !path.includes(0);

type Result = { status: "ok"; data: FileComparison } | { status: "error"; error: FileComparisonError };

export function SessionFileComparison({
  source,
  peers,
  path,
  onClose,
  finalFocus,
}: ComparisonPeers & {
  path: number[];
  onClose: () => void;
  finalFocus?: ComponentProps<typeof Dialog>["finalFocus"];
}) {
  const { t } = useI18n();
  const commands = useProfileCommands();
  const [request, setRequest] = useState<{
    peer: ComparisonPeer;
    source: ComparisonPeer;
    path: number[];
    commands: typeof commands;
    id: string;
  } | null>(null);
  const [result, setResult] = useState<{ id: string; outcome: Result } | null>(null);
  const closer = useRef(onClose);
  useLayoutEffect(() => {
    closer.current = onClose;
  });
  const eligible = peers.filter((peer) => peer.hostId !== source.hostId);
  const peerAvailable =
    !request ||
    (request.commands === commands &&
      peerKey(request.source) === peerKey(source) &&
      request.path.length === path.length &&
      request.path.every((byte, index) => byte === path[index]) &&
      eligible.some((peer) => peerKey(peer) === peerKey(request.peer)));

  useLayoutEffect(() => {
    if (!request || !peerAvailable) return;
    const left = { sessionId: request.source.sessionId, transportId: request.source.transportId };
    const right = { sessionId: request.peer.sessionId, transportId: request.peer.transportId };
    let current = true;
    let pending = true;
    void commands.sessionCompareFiles(left, right, request.id, request.path).then(
      (outcome) => {
        pending = false;
        if (current) setResult({ id: request.id, outcome });
      },
      () => {
        pending = false;
        if (current) setResult({ id: request.id, outcome: { status: "error", error: { kind: "unavailable" } } });
      },
    );
    return () => {
      current = false;
      if (pending) {
        for (const peer of [left, right]) {
          void commands.sessionCancelFileOperation(peer.sessionId, peer.transportId, request.id).catch(() => undefined);
        }
      }
    };
  }, [commands, peerAvailable, request]);

  useLayoutEffect(() => {
    if (!peerAvailable) closer.current();
  }, [peerAvailable]);

  const outcome = result && result.id === request?.id ? result.outcome : null;
  if (!peerAvailable) return null;
  const compared = outcome?.status === "ok" ? outcome.data : null;
  const error = outcome?.status === "error" ? outcome.error : null;
  const pathLabel = new TextDecoder()
    .decode(Uint8Array.from(path))
    .replace(/[\p{Cc}\u202a-\u202e\u2066-\u2069]/gu, (character) => `\\u{${character.codePointAt(0)!.toString(16)}}`);
  const start = (peer: ComparisonPeer) => {
    setResult(null);
    setRequest({ peer, source, commands, path: [...path], id: crypto.randomUUID() });
  };

  return (
    <Dialog
      open
      wide={!!request}
      title={t("compare.title")}
      description={t("compare.description")}
      closeLabel={t("compare.close")}
      finalFocus={finalFocus}
      onOpenChange={(open) => !open && onClose()}
      footer={
        <>
          {request && outcome ? (
            <Button
              variant="secondary"
              onClick={() => {
                setRequest(null);
                setResult(null);
              }}
            >
              {t("compare.chooseAgain")}
            </Button>
          ) : null}
          <Button variant="primary" onClick={onClose}>
            {t("compare.close")}
          </Button>
        </>
      }
    >
      <p className="m-0 mb-3 font-mono text-sm wrap-anywhere" dir="ltr">
        {pathLabel}
      </p>
      {request ? (
        <>
          <div className="grid grid-cols-2 gap-3 border-y border-border py-3">
            <Peer label={t("compare.source", { host: source.host })} peer={source} />
            <Peer label={t("compare.referenceHost", { host: request.peer.host })} peer={request.peer} />
          </div>
          {!outcome ? (
            <p role="status" className="mb-0 text-sm">
              {t("compare.loading")}
            </p>
          ) : null}
          {error ? (
            <p role="alert" className="mb-0 text-sm text-attention">
              {error.kind === "left" || error.kind === "right"
                ? t("compare.readError", {
                    host: error.kind === "left" ? source.endpoint : request.peer.endpoint,
                    reason: t(`session.files.preview.issue.${error.issue}`),
                  })
                : t(`compare.error.${error.kind}`)}
            </p>
          ) : null}
          {compared ? (
            <ComparisonResult compared={compared} left={source.endpoint} right={request.peer.endpoint} />
          ) : null}
        </>
      ) : (
        <>
          <Peer label={t("compare.source", { host: source.host })} peer={source} />
          <ul
            className="m-0 mt-4 list-none space-y-1 border-t border-border p-0 pt-3"
            aria-label={t("compare.reference")}
          >
            {eligible.map((peer) => (
              <li key={peerKey(peer)}>
                <Button
                  variant="ghost"
                  className="h-auto min-h-10 w-full justify-start! px-2 py-2 text-left"
                  onClick={() => start(peer)}
                >
                  <Peer label={peer.host} peer={peer} />
                </Button>
              </li>
            ))}
          </ul>
          {!eligible.length ? <p className="mb-0 text-sm text-muted-foreground">{t("compare.empty")}</p> : null}
        </>
      )}
    </Dialog>
  );
}

function Peer({ label, peer }: { label: string; peer: ComparisonPeer }) {
  return (
    <span className="flex min-w-0 flex-col text-left">
      <span className="text-xs font-medium wrap-anywhere">{label}</span>
      <bdi className="font-mono text-sm wrap-anywhere">{peer.endpoint}</bdi>
      <span className="text-xs wrap-anywhere text-muted-foreground">{peer.route}</span>
    </span>
  );
}

const rowsPerPage = 240;
type ComparedLine = { number: number; text: string };

function pageRows(blocks: ComparedBlock[], page: number) {
  const rows: { left: ComparedLine | null; right: ComparedLine | null; changed: boolean }[] = [];
  let skip = page * rowsPerPage;
  for (const block of blocks) {
    if (skip >= block.count) {
      skip -= block.count;
      continue;
    }
    // Match Rust's split_inclusive so the original endings and blank lines survive.
    const left = block.left.match(/[^\n]*\n|[^\n]+/g) ?? [];
    const right = block.right.match(/[^\n]*\n|[^\n]+/g) ?? [];
    for (let i = skip; i < block.count; i++) {
      const first = left[i];
      const second = right[i];
      rows.push({
        left: first === undefined ? null : { number: block.leftStart + i, text: first },
        right: second === undefined ? null : { number: block.rightStart + i, text: second },
        changed: block.changed && first !== second,
      });
      if (rows.length === rowsPerPage) return rows;
    }
    skip = 0;
  }
  return rows;
}

function ComparisonResult({ compared, left, right }: { compared: FileComparison; left: string; right: string }) {
  const { t } = useI18n();
  const [onlyDifferences, setOnlyDifferences] = useState(false);
  const [page, setPage] = useState(0);
  const blocks = onlyDifferences ? compared.blocks.filter((block) => block.changed) : compared.blocks;
  const count = blocks.reduce((sum, block) => sum + block.count, 0);
  const pages = Math.ceil(count / rowsPerPage);
  return (
    <>
      <div className="flex min-h-10 flex-wrap items-center justify-between gap-1 py-2">
        <div>
          <p role="status" className="m-0 text-sm font-medium">
            {t(
              compared.identical
                ? "compare.identical"
                : compared.alignmentLimited
                  ? "compare.differentLimited"
                  : "compare.different",
              { count: compared.differences },
            )}
          </p>
          {compared.omittedRows && !onlyDifferences ? (
            <p className="m-0 text-xs text-muted-foreground">{t("compare.omitted", { count: compared.omittedRows })}</p>
          ) : null}
        </div>
        {!compared.identical && !compared.alignmentLimited ? (
          <Button
            variant="ghost"
            className="aria-pressed:bg-inset"
            aria-pressed={onlyDifferences}
            onClick={() => {
              setOnlyDifferences(!onlyDifferences);
              setPage(0);
            }}
          >
            {t("compare.onlyChanges")}
          </Button>
        ) : null}
        {pages > 1 ? (
          <div className="flex flex-wrap items-center gap-1">
            <Button variant="ghost" className="px-2!" disabled={page === 0} onClick={() => setPage(page - 1)}>
              {t("compare.previousPage")}
            </Button>
            <span role="status" className="text-xs tabular-nums">
              {t("compare.page", { number: page + 1, total: pages })}
            </span>
            <Button variant="ghost" className="px-2!" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>
              {t("compare.nextPage")}
            </Button>
          </div>
        ) : null}
      </div>
      {!compared.identical ? (
        <div
          key={`${page}:${onlyDifferences}`}
          tabIndex={0}
          role="region"
          aria-label={t("compare.rows")}
          className="max-h-[44vh] overflow-auto rounded-md border border-border"
        >
          <table className="w-full table-fixed border-collapse text-left font-mono text-xs">
            <thead className="sr-only">
              <tr>
                <th scope="col">{left}</th>
                <th scope="col">{right}</th>
              </tr>
            </thead>
            <tbody>
              {pageRows(blocks, page).map((row) => (
                <tr
                  key={`${row.left?.number ?? "-"}:${row.right?.number ?? "-"}`}
                  className={row.changed ? "bg-inset" : undefined}
                >
                  <Line line={row.left} counterpart={row.right} changed={row.changed} />
                  <Line line={row.right} counterpart={row.left} changed={row.changed} />
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

function Line({
  line,
  counterpart,
  changed,
}: {
  line: ComparedLine | null;
  counterpart: ComparedLine | null;
  changed: boolean;
}) {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState(false);
  if (!line) return <td className="border-b border-border px-2 align-top first:border-r" />;
  const ending = line.text.endsWith("\r\n") ? "CRLF" : line.text.endsWith("\n") ? "LF" : "";
  const text = ending ? line.text.slice(0, ending === "CRLF" ? -2 : -1) : line.text;
  let display = text;
  if (text.length > 1200 && !expanded) {
    let firstDifference = 0;
    if (changed && counterpart) {
      for (
        ;
        firstDifference < text.length && text[firstDifference] === counterpart.text[firstDifference];
        firstDifference++
      ) {
        /* find the first changed span */
      }
    }
    const start = Math.max(0, firstDifference - 320);
    const end = start + 960;
    display = `${start ? "…" : ""}${text.slice(start, end)}${end < text.length ? "…" : ""}`;
  }
  return (
    <td className="border-b border-border px-2 py-1 align-top first:border-r">
      <span className="mr-2 inline-block min-w-5 align-top text-muted-foreground tabular-nums">{line.number}</span>
      {changed ? (
        <span aria-label={t("compare.changedLine")} className="mr-1 text-primary">
          ≠
        </span>
      ) : null}
      <bdi className="wrap-anywhere whitespace-pre-wrap">{display}</bdi>
      {changed ? <span className="ml-2 text-muted-foreground">{ending || t("compare.noEnding")}</span> : null}
      {text.length > 1200 ? (
        <Button
          variant="ghost"
          className="h-auto! min-h-7 px-1! font-sans text-xs!"
          aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}
        >
          {t(expanded ? "compare.collapseLine" : "compare.expandLine")}
        </Button>
      ) : null}
    </td>
  );
}
