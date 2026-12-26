// SPDX-License-Identifier: Apache-2.0
import { useProfileCommands } from "./account-profiles";
import {
  Button,
  Confirm,
  Dialog,
  HostEgg,
  IconButton,
  Mark,
  TextAreaField,
  shortcutModifier,
  useContextMenu,
  type MarkMood,
} from "@scoplen/ui";
import {
  TerminalBoundsError,
  TerminalSnapshotSizeError,
  type ScoplenTerminalElement,
  type TerminalSnapshot,
  type TerminalSplitDirection,
} from "@scoplen/terminal";
import { ArrowDown, Bell, Columns2, Ellipsis, FolderOpen, History, ListChecks, Rows2, Search, X } from "lucide-react";
import { Channel } from "@tauri-apps/api/core";
import { Terminal, type TerminalSink, type TerminalSource } from "@scoplen/terminal/react";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useI18n } from "./i18n";
import { useDesktopClipboard } from "./menus";
import {
  type SessionEvent,
  type PreparationEvent,
  type PreparationContext,
  type SessionTransferIssue,
  type SessionPreparationIntent,
  type SessionTarget,
  type TeamSshPolicyDenial,
  type WorkspaceFilesInput,
  type WorkspaceDirectory,
} from "./ipc/bindings";
import { TeamAccessRequests } from "./team-access-requests";
import { sshEndpoint } from "./inventory/connection-login";
import { SessionFilePreview } from "./session-file-preview";
import { isAbsoluteFilePath, SessionFileComparison, type ComparisonPeer } from "./session-file-comparison";
import { useTerminalColors, xtermTheme } from "./terminal-colors";
import { useTerminalProfiles } from "./terminal-profiles";
import { SessionFiles, type EnqueueFeedback, type FileOperationOutcome, type FileReveal } from "./session-files";
import { dismissUploadAttention, initialUploadAttention, recordUploadAttention } from "./session-upload-attention";
import { useSessionTransfers } from "./use-session-transfers";
import { SessionSnippetsButton, type SnippetTarget } from "./session-snippets";
import { SessionBatchDialog } from "./session-batch";
import { SessionCommandHistory, type SessionCommandHistoryItem } from "./session-command-history";
import { SessionSearch } from "./session-search";
import { SessionDiagnostics, createSessionDiagnostics } from "./session-diagnostics";
import { SessionMonitor, hasBaseline } from "./session-monitor";
import { SessionForwards, useSessionForwards } from "./session-forwards";
import type { ForwardController } from "./use-forwards";
import {
  TrustDialog,
  PassphraseDialog,
  InteractiveDialog,
  TrustSourceDetails,
  HopIdentity,
} from "./preparation-dialogs";

export type SessionState =
  | "verifying"
  | "trusting"
  | "command"
  | "passphrase"
  | "keyboardInteractive"
  | "connecting"
  | "reconnecting"
  | "connected"
  | "closed"
  | "failed";

export type LiveTerminal = { historyId: string; ringing: boolean; isConnected: () => boolean };

type PasteIssue = "session.inputTooLarge" | "session.paste.unsafe";

/** The face the host's egg makes in each state. */
const sessionFaces: Record<SessionState, { mood: MarkMood; active: boolean; attention: boolean }> = {
  verifying: { mood: "awake", active: true, attention: false },
  trusting: { mood: "awake", active: true, attention: true },
  command: { mood: "awake", active: true, attention: true },
  passphrase: { mood: "awake", active: true, attention: true },
  keyboardInteractive: { mood: "awake", active: true, attention: true },
  connecting: { mood: "awake", active: true, attention: false },
  reconnecting: { mood: "awake", active: true, attention: false },
  connected: { mood: "rest", active: true, attention: false },
  closed: { mood: "closed", active: false, attention: false },
  failed: { mood: "low", active: false, attention: true },
};

/** A small output surface for the first live SSH session slice. */
export function SessionTerminal({
  target,
  label,
  active = true,
  onClose,
  onShellExit,
  onStateChange,
  onLabelChange,
  onBackgroundOutput,
  onOpenColors,
  savedOutput,
  savedTerminalProfile,
  registerClose,
  sessionId: restoredSessionId,
  onSplit,
  splitIssue,
  registerFocus,
  registerSnippetTarget,
  getSnippetTargets,
  forwardRuntime,
  onConnect,
  initialFiles,
  onFilesChange,
  registerFiles,
  justSaved = false,
  reviewedRevision,
  comparisonPeers = [],
  onComparisonPeer,
}: {
  target: SessionTarget;
  label: string;
  /** One explicit Workspace Open's initial Files intent. */
  initialFiles?: WorkspaceDirectory | null;
  onFilesChange?: (files: WorkspaceFilesInput) => void;
  registerFiles?: (open: () => void) => () => void;
  justSaved?: boolean;
  reviewedRevision?: string;
  comparisonPeers?: ComparisonPeer[];
  onComparisonPeer?: (peer: ComparisonPeer | null) => void;
  /** Only the selected session may display its pending prompt. */
  active?: boolean;
  onClose: (discardOutput?: boolean) => void;
  /** False while another pane owns the workspace close operation. */
  onShellExit?: () => boolean;
  savedOutput?: TerminalSnapshot;
  /** Rust-resolved current Login selection for read-only saved output. */
  savedTerminalProfile?: string | null;
  /** Stable logical identity supplied by the owning pane or saved-Workspace Open. */
  sessionId?: string;
  registerClose?: (close: (discard?: boolean) => Promise<boolean>) => () => void;
  /** Explicitly start one independent ordinary terminal beside this pane. */
  onSplit?: (direction: TerminalSplitDirection) => void;
  splitIssue?: string;
  /** Register actual input focus without transferring session ownership. */
  registerFocus?: (focus: () => void) => () => void;
  registerSnippetTarget?: (target: () => SnippetTarget | null) => () => void;
  getSnippetTargets?: () => SnippetTarget[];
  forwardRuntime?: ForwardController;
  /** Open a separate ordinary connection after reviewing an approved request. */
  onConnect?: (target: SessionTarget) => void;
  /** Supplied only while this pane is offscreen. */
  onBackgroundOutput?: () => void;
  /** Told whenever the connection state changes, so the window can show it on the tab. */
  onStateChange?: (state: SessionState, live?: LiveTerminal) => void;
  /** Current target label resolved through ordinary Login preparation. */
  onLabelChange?: (label: string, identity: string, hostId: string, revision?: string) => void;
  /** Opens the terminal color settings. */
  onOpenColors?: () => void;
}) {
  const profileId = target.profileId;
  const targetKind = target.kind;
  const {
    origin = "",
    accountId = "",
    organizationId = "",
    deviceId = "",
  } = target.kind !== "personal" ? target.source : {};
  const hostId = target.kind === "organizationAccessRequest" ? target.hostId : "";
  const remoteUser = target.kind === "organizationAccessRequest" ? target.remoteUser : "";
  const connectionTarget = useMemo<SessionTarget>(
    () =>
      targetKind === "personal"
        ? { kind: "personal", profileId }
        : targetKind === "organizationAccessRequest"
          ? {
              kind: "organizationAccessRequest",
              profileId,
              source: { origin, accountId, organizationId, deviceId },
              hostId,
              remoteUser,
            }
          : { kind: "organization", profileId, source: { origin, accountId, organizationId, deviceId } },
    [targetKind, profileId, origin, accountId, organizationId, deviceId, hostId, remoteUser],
  );
  const commands = useProfileCommands();
  const clipboard = useDesktopClipboard();
  const profiles = useTerminalProfiles();
  const directoryReady = !profiles || profiles.directory !== null;
  const appearanceReady = directoryReady || !!profiles?.issue;
  const [profileName, setProfileName] = useState(savedTerminalProfile ?? null);
  const namedProfile = profiles?.directory?.named.find((entry) => entry.name === profileName);
  const appearance = namedProfile?.settings ?? profiles?.directory?.defaultProfile;
  const { t, locale } = useI18n();
  const titleId = useId();
  const [state, setState] = useState<SessionState>(savedOutput ? "closed" : "verifying");
  const [offline, setOffline] = useState(!!savedOutput);
  const [restored, setRestored] = useState(!savedOutput);
  const [saveError, setSaveError] = useState<"save" | "size" | "restore" | null>(null);
  const [inputIssue, setInputIssue] = useState<
    "session.clipboardUnavailable" | "session.history.insertFailed" | PasteIssue | null
  >(null);
  const [closeFailed, setCloseFailed] = useState(false);
  const [closingView, setClosingView] = useState(false);
  const closing = useRef(false);
  const checkpointTransport = useRef<string | null>(null);
  const checkpointSequence = useRef(0);
  const outputRevision = useRef(0);
  const lastOutputAt = useRef<number | null>(null);
  const savedRevision = useRef(0);
  const quietWaiters = useRef(new Set<() => void>());
  const checkpointTail = useRef<Promise<void>>(Promise.resolve());
  const [error, setError] = useState<string | null>(null);
  const [policyDenial, setPolicyDenial] = useState<TeamSshPolicyDenial | null>(null);
  const [requestsOpen, setRequestsOpen] = useState(false);
  const [hostPrompt, setHostPrompt] = useState<Extract<PreparationEvent, { kind: "trust" }> | null>(null);
  const [commandPrompt, setCommandPrompt] = useState<Extract<PreparationEvent, { kind: "commandExecution" }> | null>(
    null,
  );
  const hostKey = hostPrompt?.hostKey ?? null;
  const [verified, setVerified] = useState<Array<Extract<PreparationEvent, { kind: "verified" }>>>([]);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [activity] = useState(createSessionDiagnostics);
  const [filesOpen, setFilesOpen] = useState(!!initialFiles);
  const [initialDirectory, setInitialDirectory] = useState(initialFiles ?? null);
  const [fileReveal, setFileReveal] = useState<FileReveal | null>(null);
  const filesPath = useRef(initialFiles?.path ?? [46]);
  const firstTransport = useRef(true);
  const reportFiles = useRef(onFilesChange);
  useEffect(() => {
    reportFiles.current = onFilesChange;
  }, [onFilesChange]);
  const changeFilesOpen = useCallback((open: boolean) => {
    if (!open) {
      setInitialDirectory(null);
      setFileReveal(null);
      filesPath.current = [46];
    }
    setFilesOpen(open);
    reportFiles.current?.(open ? { kind: "open", path: filesPath.current } : { kind: "closed" });
  }, []);
  const changeFilesDirectory = useCallback((path: number[]) => {
    filesPath.current = path;
    reportFiles.current?.({ kind: "open", path });
  }, []);
  useEffect(() => registerFiles?.(() => changeFilesOpen(true)), [registerFiles, changeFilesOpen]);
  const [findOpen, setFindOpen] = useState(false);
  const [enqueueIssue, setEnqueueIssue] = useState<SessionTransferIssue | null>(null);
  const latestEnqueue = useRef<string | null>(null);
  const [uploadAttention, setUploadAttention] = useState(initialUploadAttention);
  const filesToggle = useRef<HTMLButtonElement>(null);
  const [context, setContext] = useState<PreparationContext | null>(null);
  const [passphrasePrompt, setPassphrasePrompt] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<Extract<PreparationEvent, { kind: "keyboardInteractive" }> | null>(null);
  const [challengeError, setChallengeError] = useState<string | null>(null);
  const currentPrompt = useRef<string | null>(null);
  const [trustError, setTrustError] = useState<string | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [passphraseError, setPassphraseError] = useState<string | null>(null);
  const [source, setSource] = useState<TerminalSource | null>(null);
  const [hasOutput, setHasOutput] = useState(!!savedOutput);
  const [transportPending, setTransportPending] = useState(false);
  const [everReady, setEverReady] = useState(false);
  const hadShell = useRef(false);
  const [freshShell, setFreshShell] = useState(false);
  const [sessionId] = useState(() => restoredSessionId ?? crypto.randomUUID());
  const forwards = useSessionForwards(sessionId);
  const { begin: beginForwards, receive: receiveForwards, load: loadForwards } = forwards;
  const [runRevision, setRunRevision] = useState(0);
  const transfers = useSessionTransfers(
    sessionId,
    active && !offline,
    !active && !offline && !closingView && state === "connected" && filesOpen && !!initialDirectory,
  );
  const [transportId, setTransportId] = useState<string | null>(null);
  const [historyId, setHistoryId] = useState<string | null>(null);
  const bellOwner = appearance?.visualBell && state === "connected" && !offline && !closingView ? transportId : null;
  const [bellFor, setBellFor] = useState<string | null>(null);
  if (bellFor && bellFor !== bellOwner) setBellFor(null);
  const ringing = bellFor !== null && bellFor === bellOwner;
  useEffect(() => {
    if (!bellFor) return;
    const timer = window.setTimeout(() => setBellFor((current) => (current === bellFor ? null : current)), 2000);
    return () => window.clearTimeout(timer);
  }, [bellFor]);
  const currentTransport = useRef<string | null>(null);
  const [automatic, setAutomatic] = useState(false);
  const [retry, setRetry] = useState<{ attempt: number; delaySeconds: number } | null>(null);
  const [lastSeenDuringRetry, setLastSeenDuringRetry] = useState<number | null>(null);
  const mounted = useRef(true);
  const generation = useRef(0);
  const connecting = useRef(false);
  const retrying = useRef(false);
  const connectionEnded = useRef(false);
  const pendingShellExit = useRef(false);
  const localEnd = useRef<{ state: "closed" | "failed"; message: string | null } | null>(null);
  const trusting = useRef(false);
  const reportOutput = useRef(onBackgroundOutput);
  const notified = useRef(false);
  const selected = useRef(active);
  useLayoutEffect(() => {
    selected.current = active;
    reportOutput.current = onBackgroundOutput;
    if (!onBackgroundOutput || active) notified.current = false;
  }, [onBackgroundOutput, active]);
  const reportState = useRef(onStateChange);
  const reportLabel = useRef(onLabelChange);
  const reportComparison = useRef(onComparisonPeer);
  const translate = useRef(t);
  useEffect(() => {
    reportState.current = onStateChange;
    reportLabel.current = onLabelChange;
    reportComparison.current = onComparisonPeer;
    translate.current = t;
  });
  useLayoutEffect(() => {
    const live =
      state === "connected" && historyId && transportId && !offline && !closingView
        ? {
            historyId,
            ringing,
            isConnected: () =>
              mounted.current &&
              currentTransport.current === transportId &&
              !connectionEnded.current &&
              !closing.current,
          }
        : undefined;
    reportState.current?.(state, live);
  }, [state, historyId, transportId, offline, closingView, ringing]);

  const reportFileOutcome = useCallback((outcome: FileOperationOutcome) => {
    setUploadAttention((current) => recordUploadAttention(current, outcome));
  }, []);
  const reportEnqueue = useCallback((feedback: EnqueueFeedback) => {
    if (feedback.phase === "started") latestEnqueue.current = feedback.requestId;
    if (latestEnqueue.current === feedback.requestId) setEnqueueIssue(feedback.issue);
  }, []);

  const connectSession = useCallback(() => {
    if (!mounted.current || connecting.current) return;
    const current = generation.current;
    connecting.current = true;
    connectionEnded.current = false;
    localEnd.current = null;
    setTransportPending(true);
    setState("connecting");
    setError(null);
    setPolicyDenial(null);
    setRequestsOpen(false);
    setSource({
      subscribe(onChunk, { signal }) {
        let active = true;
        let ended = false;
        const stop = () => {
          if (!active) return;
          active = false;
          // After an exit the pane owns cleanup, including its final output checkpoint.
          if (!ended && !connectionEnded.current) void commands.sessionCloseTransport(sessionId).catch(() => undefined);
        };
        signal.addEventListener("abort", stop, { once: true });

        const clearPreparation = () => {
          trusting.current = false;
          setTrustBusy(false);
          setTrustError(null);
          setHostPrompt(null);
          setCommandPrompt(null);
          setPassphrasePrompt(null);
          setChallenge(null);
          setChallengeError(null);
          currentPrompt.current = null;
          setPassphraseError(null);
        };
        const messages = new Channel<SessionEvent | ArrayBuffer>((event) => {
          if (!active || ended || !mounted.current || current !== generation.current) return;
          if (event instanceof ArrayBuffer) {
            const chunk = new Uint8Array(event);
            const transport = currentTransport.current;
            if (connectionEnded.current || !transport || chunk.length < 16) return;
            const expected = transport.replaceAll("-", "");
            for (let index = 0; index < 16; index++) {
              if (chunk[index] !== Number.parseInt(expected.slice(index * 2, index * 2 + 2), 16)) return;
            }
            const data = chunk.subarray(16);
            if (data.length) {
              if (!selected.current && !notified.current && reportOutput.current) {
                notified.current = true;
                reportOutput.current();
              }
              lastOutputAt.current = Date.now();
              activity.output(data.byteLength, lastOutputAt.current);
              if (outputRevision.current++ === 0) setHasOutput(true);
            }
            onChunk(data);
            return;
          }
          if (localEnd.current && event.kind !== "closed" && event.kind !== "failed") return;
          if (
            connectionEnded.current &&
            event.kind !== "starting" &&
            event.kind !== "closed" &&
            event.kind !== "failed"
          )
            return;
          switch (event.kind) {
            case "starting":
              pendingShellExit.current = false;
              notified.current = false;
              activity.record(event.automatic ? "reconnecting" : "connecting");
              setHistoryId(null);
              setCloseFailed(false);
              setFreshShell(false);
              setInputIssue(null);
              beginForwards(event.transportId);
              checkpointTransport.current = event.transportId;
              if (firstTransport.current) firstTransport.current = false;
              else changeFilesOpen(false);
              clearPreparation();
              currentTransport.current = event.transportId;
              setTransportId(event.transportId);
              connectionEnded.current = false;
              setTransportPending(true);
              setAutomatic(event.automatic);
              setRetry(null);
              setContext(null);
              setVerified([]);
              setDetailsOpen(false);
              setError(null);
              setState(event.automatic ? "reconnecting" : "connecting");
              break;
            case "preparation": {
              if (currentTransport.current !== event.transportId) return;
              clearPreparation();
              const preparation = event.event;
              if (preparation.kind === "verified") activity.record("verified");
              if (preparation.kind === "progress" && preparation.phase === "authenticating")
                activity.record("authenticating");
              setContext(preparation.context);
              if (preparation.context.target) {
                setProfileName(preparation.context.terminalProfile);
                reportLabel.current?.(
                  `${preparation.context.host} · ${preparation.context.login}`,
                  sshEndpoint(
                    preparation.context.address,
                    preparation.context.port,
                    preparation.context.username,
                    true,
                  ),
                  preparation.context.hostId,
                  preparation.context.revision ?? undefined,
                );
              }
              if (preparation.kind === "verified") {
                setVerified((current) => [
                  ...current.filter((item) => item.context.position !== preparation.context.position),
                  preparation,
                ]);
                break;
              }
              setHostPrompt(preparation.kind === "trust" ? preparation : null);
              setCommandPrompt(preparation.kind === "commandExecution" ? preparation : null);
              setPassphrasePrompt(preparation.kind === "passphrase" ? preparation.promptId : null);
              setChallenge(preparation.kind === "keyboardInteractive" ? preparation : null);
              currentPrompt.current = preparation.kind === "progress" ? null : preparation.promptId;
              setPassphraseError(
                preparation.kind === "passphrase" && preparation.incorrect
                  ? translate.current("session.passphrase.incorrect")
                  : null,
              );
              setState(
                preparation.kind === "commandExecution"
                  ? "command"
                  : preparation.kind === "trust"
                    ? "trusting"
                    : preparation.kind === "keyboardInteractive"
                      ? "keyboardInteractive"
                      : preparation.kind === "passphrase"
                        ? "passphrase"
                        : "connecting",
              );
              break;
            }
            case "ready":
              if (currentTransport.current !== event.transportId) return;
              activity.record("connected");
              setHistoryId(event.historyId);
              clearPreparation();
              setState("connected");
              setFreshShell(hadShell.current);
              if (hadShell.current && outputRevision.current > 0) {
                // Reset the old shell's parser modes while retaining the normal scrollback.
                const boundary = translate.current("session.reconnected.boundary");
                onChunk(new TextEncoder().encode(`\x18\x1b[?1047l\x1b[!p\r\n── ${boundary} ──\r\n`));
                outputRevision.current += 1;
              }
              hadShell.current = true;
              setEverReady(true);
              setTransportPending(false);
              setAutomatic(false);
              setRetry(null);
              setError(null);
              setPolicyDenial(null);
              void loadForwards(event.transportId);
              break;
            case "forwards":
              if (currentTransport.current !== event.transportId) return;
              receiveForwards(event.transportId, event.entries);
              break;
            case "retrying":
              activity.record("retrying", event.attempt);
              setPolicyDenial(null);
              setRequestsOpen(false);
              beginForwards(null);
              clearPreparation();
              currentTransport.current = null;
              setTransportId(null);
              setRetry({ attempt: event.attempt, delaySeconds: event.delaySeconds });
              setLastSeenDuringRetry(lastOutputAt.current);
              setAutomatic(true);
              setState("reconnecting");
              setError(event.error);
              break;
            case "closed":
            case "failed":
              if (
                event.kind === "closed" &&
                event.exitedTransportId &&
                !localEnd.current &&
                event.exitedTransportId !== currentTransport.current
              )
                return;
              pendingShellExit.current =
                event.kind === "closed" &&
                !!event.exitedTransportId &&
                !localEnd.current &&
                !connectionEnded.current &&
                !closing.current;
              activity.record(localEnd.current?.state ?? event.kind);
              beginForwards(null);
              clearPreparation();
              connectionEnded.current = true;
              for (const resolve of quietWaiters.current) resolve();
              quietWaiters.current.clear();
              currentTransport.current = null;
              setTransportId(null);
              setTransportPending(false);
              setAutomatic(false);
              setRetry(null);
              setState(localEnd.current?.state ?? event.kind);
              setPolicyDenial(
                event.kind === "failed" && !localEnd.current ? (event.teamSshPolicyDenial ?? null) : null,
              );
              setRequestsOpen(false);
              setError(
                localEnd.current?.message ??
                  (event.kind === "failed"
                    ? event.teamSshFailure === "certificateRevoked"
                      ? translate.current("teams.ssh.revoked")
                      : event.teamSshFailure === "certificateQuotaExceeded"
                        ? translate.current("teams.ssh.quotaExceeded")
                        : event.teamSshPolicyDenial
                          ? translate.current("teams.error.accessDenied")
                          : event.error
                    : null),
              );
              break;
          }
        });
        void commands
          .sessionReserveTransport(sessionId, true, reviewedRevision ?? null)
          .then((reservation) => {
            if (reservation.status === "error") return reservation;
            if (
              !active ||
              closing.current ||
              connectionEnded.current ||
              !mounted.current ||
              current !== generation.current
            ) {
              void commands.sessionCloseTransport(sessionId).catch(() => undefined);
              return { status: "ok" as const, data: null };
            }
            return commands.sessionConnect(connectionTarget, null, true, sessionId, messages);
          })
          .then((result) => {
            if (!active || !mounted.current || current !== generation.current) return;
            ended = true;
            beginForwards(null);
            clearPreparation();
            currentTransport.current = null;
            setTransportId(null);
            if (connectionEnded.current) return;
            activity.record(result.status === "ok" ? "closed" : "failed");
            if (result.status === "ok") {
              setState("closed");
            } else {
              setState("failed");
              setError(result.error);
            }
          })
          .catch((cause: unknown) => {
            if (!active || !mounted.current || current !== generation.current) return;
            beginForwards(null);
            ended = true;
            clearPreparation();
            currentTransport.current = null;
            setTransportId(null);
            if (connectionEnded.current) return;
            activity.record("failed");
            setState("failed");
            setError(cause instanceof Error ? cause.message : String(cause));
          })
          .finally(() => {
            if (!active || !mounted.current || current !== generation.current) return;
            connectionEnded.current = true;
            for (const resolve of quietWaiters.current) resolve();
            quietWaiters.current.clear();
            connecting.current = false;
            setTransportPending(false);
          });

        return { unsubscribe: stop };
      },
    });
  }, [
    connectionTarget,
    sessionId,
    reviewedRevision,
    commands,
    activity,
    beginForwards,
    receiveForwards,
    loadForwards,
    changeFilesOpen,
  ]);

  const [historyOpen, setHistoryOpen] = useState(false);
  const [batchDraft, setBatchDraft] = useState<{ command: string; targets: SnippetTarget[] } | null>(null);
  const [historyItems, setHistoryItems] = useState<SessionCommandHistoryItem[]>([]);
  const [historyTransport, setHistoryTransport] = useState(transportId);
  const historyButton = useRef<HTMLButtonElement>(null);
  const batchButton = useRef<HTMLButtonElement>(null);
  if (transportId !== historyTransport) {
    setHistoryTransport(transportId);
    setHistoryOpen(false);
    setBatchDraft(null);
    setHistoryItems([]);
  }
  // PTY keystrokes can be authentication responses. Only remember explicit commands
  // accepted by the queue for this exact transport.
  const localTarget = useCallback((): SnippetTarget | null => {
    if (state !== "connected" || offline || closingView || !transportId) return null;
    const canSend = () =>
      mounted.current && currentTransport.current === transportId && !connectionEnded.current && !closing.current;
    const rememberCommand = (command: string) => {
      if (
        !canSend() ||
        command.length > 4096 ||
        command.startsWith(" ") ||
        /(?:password|passwd|token|secret|api[_-]?key|private[_-]?key|BEGIN (?:RSA|OPENSSH))/i.test(command)
      )
        return;
      const item = { id: crypto.randomUUID(), command, at: Date.now() };
      setHistoryItems((current) => [...current.filter((old) => old.command !== command).slice(-99), item]);
    };
    return canSend()
      ? {
          sessionId,
          transportId,
          target: label,
          canSend,
          source: context?.source,
          rememberCommand,
          onInputQueued: activity.input,
        }
      : null;
  }, [state, offline, closingView, transportId, sessionId, label, context?.source, activity]);
  const inputSink = useMemo<TerminalSink>(
    () => ({
      async write(bytes) {
        if (!transportId) return;
        const result = await commands.sessionInput(sessionId, transportId, Array.from(bytes));
        if (result.status === "error") throw new Error(result.error);
        if (currentTransport.current === transportId) activity.input(bytes.byteLength);
      },
    }),
    [sessionId, transportId, commands, activity],
  );
  const sendBatchCommand = useCallback(
    async (target: SnippetTarget, bytes: Uint8Array): Promise<"sent" | "failed" | "unavailable"> => {
      if (!target.canSend()) return "unavailable";
      const result = await commands.sessionInput(target.sessionId, target.transportId, Array.from(bytes));
      if (result.status === "ok" && target.canSend()) target.onInputQueued?.(bytes.byteLength);
      return result.status === "ok" ? "sent" : "failed";
    },
    [commands],
  );
  const { colors: sharedColors } = useTerminalColors();
  const terminal = useRef<ScoplenTerminalElement>(null);
  const [linesBelow, setLinesBelow] = useState(0);
  const [pasteContents, setPasteContents] = useState<{ text: string; issue: PasteIssue | null } | null>(null);
  const pasteLines = pasteContents?.text ? pasteContents.text.split(/\r\n|\r|\n/).length : 0;
  const pasteReview = useRef<((text: string | null) => void) | null>(null);
  const detailsButton = useRef<HTMLButtonElement>(null);
  const [selectedPath, setSelectedPath] = useState<{ path: number[]; name: string; text: string } | null>(null);
  const [pathAction, setPathAction] = useState<{
    kind: "compare" | "preview";
    transport: string;
    entry: NonNullable<typeof selectedPath>;
  } | null>(null);
  const onTerminalSelection = useCallback((text: string) => {
    if (!text.startsWith("/") || text.length > 4096 || /\p{Cc}/u.test(text)) {
      setSelectedPath(null);
      return;
    }
    const path = Array.from(new TextEncoder().encode(text));
    setSelectedPath(isAbsoluteFilePath(path) ? { path, name: text.split("/").at(-1)!, text } : null);
  }, []);
  const visibleTransport = active && state === "connected" && !closingView ? transportId : null;
  const [monitorTransport, setMonitorTransport] = useState<string | null>(null);
  const [selectionOwner, setSelectionOwner] = useState<string | null>(null);
  if (selectionOwner !== visibleTransport) {
    setSelectionOwner(visibleTransport);
    setMonitorTransport(null);
    setSelectedPath(null);
    setPathAction(null);
    setPasteContents(null);
  }
  useLayoutEffect(
    () => () => {
      pasteReview.current?.(null);
      pasteReview.current = null;
    },
    [visibleTransport],
  );
  const pasteIssue = useCallback((text: string): PasteIssue | null => {
    const element = terminal.current;
    if (!element || element.pasteByteLength(text) > element.maxInputBytes) return "session.inputTooLarge";
    // Check clipboard content before xterm adds its own bracketed-paste control sequences.
    if (/(?![\t\r\n])[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(text)) return "session.paste.unsafe";
    return null;
  }, []);
  const reviewPaste = useCallback(
    (text: string) => {
      if (
        !visibleTransport ||
        visibleTransport !== currentTransport.current ||
        connectionEnded.current ||
        closing.current ||
        pasteReview.current
      )
        return null;
      const issue = pasteIssue(text);
      setInputIssue(issue);
      if (issue) return null;
      if (!/[\r\n]/.test(text)) return text;
      return new Promise<string | null>((resolve) => {
        pasteReview.current = resolve;
        setPasteContents({ text, issue: null });
      });
    },
    [visibleTransport, pasteIssue],
  );
  const finishPasteReview = (text: string | null) => {
    pasteReview.current?.(text);
    pasteReview.current = null;
    setPasteContents(null);
  };
  const runClipboardAction = (action: "copySelection" | "paste" | "copyAll") => {
    setInputIssue(null);
    void terminal.current?.[action]();
  };
  const findInput = useRef<HTMLInputElement>(null);
  const mac = /Mac/.test(navigator.platform);
  const openFind = () => {
    setFindOpen(true);
    findInput.current?.focus();
  };
  const insertPath = async (path: string) => {
    const destination = localTarget();
    if (!selected.current || !visibleTransport || destination?.transportId !== visibleTransport || !terminal.current)
      return;
    if (!path || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(path)) {
      setInputIssue("session.paste.unsafe");
      return;
    }
    // One POSIX shell word. Do not submit it, remember it or broadcast it.
    const fromHome = path.startsWith("./");
    const name = fromHome ? path.slice(2) : path;
    const word = "'" + name.replaceAll("'", "'\"'\"'") + "'";
    const data = new TextEncoder().encode(fromHome ? '"$HOME"/' + word : word);
    if (data.length > terminal.current.maxInputBytes) {
      setInputIssue("session.inputTooLarge");
      return;
    }
    setInputIssue(null);
    const status = await sendBatchCommand(destination, data).catch(() => "failed");
    if (!destination.canSend()) return;
    if (status !== "sent") setInputIssue("session.history.insertFailed");
    else if (selected.current) terminal.current?.focusInput();
  };
  const returnInputFocus = () => {
    if (selected.current) terminal.current?.focusInput();
    return false;
  };
  useEffect(
    () =>
      registerFocus?.(() => {
        if (!["trusting", "passphrase", "keyboardInteractive"].includes(state) && !detailsOpen) {
          if (findOpen) findInput.current?.focus();
          else terminal.current?.focusInput();
        }
      }),
    [registerFocus, state, detailsOpen, findOpen],
  );
  useEffect(() => registerSnippetTarget?.(localTarget), [registerSnippetTarget, localTarget]);
  const openBatch = (command: string) => {
    const target = localTarget();
    if (!target) return;
    const targets = (getSnippetTargets?.() ?? [target]).map((candidate) =>
      candidate.location
        ? { ...candidate, target: candidate.target + " · " + t("palette.location", candidate.location) }
        : candidate,
    );
    setBatchDraft({ command, targets });
  };
  const menu = useContextMenu();

  // The remote terminal follows the window: the size is sent once the session
  // is connected, and again whenever the grid changes.
  const size = useRef<{ columns: number; rows: number } | null>(null);
  const sendSize = useCallback(() => {
    if (!size.current || !transportId) return;
    void commands.sessionResize(sessionId, transportId, size.current.columns, size.current.rows).catch(() => undefined);
  }, [sessionId, transportId, commands]);
  useEffect(() => {
    if (state === "connected") sendSize();
  }, [state, sendSize]);
  const colors = appearance?.colors ?? sharedColors;
  const { fontFamily, fontSize, cursorBlink, cursorStyle, scrollback } = appearance ?? {};
  const [fontOffset, setFontOffset] = useState(0);
  const normalSize = fontSize ?? 14;
  const displaySize = Math.max(8, Math.min(48, normalSize + fontOffset));
  const adjustFont = (delta: -1 | 0 | 1) => {
    setFontOffset(delta === 0 ? 0 : Math.max(8, Math.min(48, displaySize + delta)) - normalSize);
  };
  const terminalProfile = useMemo(
    () => ({
      cursorBlink: true,
      scrollback: 2_000,
      ...(fontFamily === undefined ? {} : { fontFamily, cursorBlink, cursorStyle, scrollback }),
      fontSize: displaySize,
      theme: xtermTheme(colors),
    }),
    [fontFamily, displaySize, cursorBlink, cursorStyle, scrollback, colors],
  );

  const closeTransport = useCallback(() => {
    void commands.sessionCloseTransport(sessionId).catch(() => undefined);
  }, [sessionId, commands]);

  const checkpoint = useCallback(
    (force = false) => {
      const ownerGeneration = generation.current;
      const transport = checkpointTransport.current;
      const operation = checkpointTail.current
        .catch(() => undefined)
        .then(async () => {
          if (!mounted.current || ownerGeneration !== generation.current || checkpointTransport.current !== transport)
            return;
          if (
            !transport ||
            !terminal.current ||
            !outputRevision.current ||
            (!force && savedRevision.current === outputRevision.current)
          )
            return;
          const revision = outputRevision.current;
          const snapshot = await terminal.current.serialize();
          if (!mounted.current || ownerGeneration !== generation.current || checkpointTransport.current !== transport)
            return;
          const result = await commands.sessionSaveOutput(sessionId, transport, ++checkpointSequence.current, snapshot);
          if (mounted.current && ownerGeneration === generation.current && checkpointTransport.current === transport) {
            if (result.status === "error") throw new Error(result.error);
            savedRevision.current = revision;
            setSaveError(null);
            setCloseFailed(false);
          }
        });
      checkpointTail.current = operation;
      return operation;
    },
    [sessionId, commands],
  );

  const prepareClose = useCallback(
    async (discard = false) => {
      if (closing.current) return false;
      pendingShellExit.current = false;
      if (discard) return true;
      closing.current = true;
      setClosingView(true);
      try {
        if (!offline && connecting.current && !connectionEnded.current) {
          let timer: ReturnType<typeof setTimeout> | undefined;
          let resolveQuiet!: () => void;
          const quiet = new Promise<void>((resolve, reject) => {
            resolveQuiet = resolve;
            quietWaiters.current.add(resolve);
            timer = setTimeout(() => reject(new Error("terminal close timed out")), 10_000);
          });
          try {
            await Promise.all([
              quiet,
              commands.sessionStopReconnecting(sessionId).then((result) => {
                if (result.status === "error" && checkpointTransport.current) throw new Error(result.error);
              }),
            ]);
          } finally {
            clearTimeout(timer);
            quietWaiters.current.delete(resolveQuiet);
          }
        }
        if (!offline) await checkpoint(true);
        return true;
      } catch (error) {
        setSaveError(error instanceof TerminalSnapshotSizeError ? "size" : "save");
        setCloseFailed(true);
        return false;
      } finally {
        closing.current = false;
        setClosingView(false);
      }
    },
    [offline, sessionId, checkpoint, commands],
  );
  useEffect(() => registerClose?.(prepareClose), [registerClose, prepareClose]);

  useEffect(() => {
    if (state !== "closed" || !pendingShellExit.current || !onShellExit) return;
    if (uploadAttention.unknown || uploadAttention.stagingMayRemain || onShellExit()) {
      pendingShellExit.current = false;
    }
  }, [state, uploadAttention, onShellExit]);

  useEffect(() => {
    if (offline) return;
    const timer = setInterval(() => {
      if (closing.current) return;
      const current = generation.current;
      const transport = checkpointTransport.current;
      void checkpoint().catch((error) => {
        if (mounted.current && current === generation.current && checkpointTransport.current === transport)
          setSaveError(error instanceof TerminalSnapshotSizeError ? "size" : "save");
      });
    }, 5_000);
    return () => clearInterval(timer);
  }, [offline, checkpoint]);

  useEffect(() => {
    if (!savedOutput || !directoryReady) return;
    let active = true;
    void Promise.resolve()
      .then(async () => {
        if (active) await terminal.current?.restore(savedOutput);
      })
      .then(() => {
        if (active) setRestored(true);
      })
      .catch(() => {
        if (active) setSaveError("restore");
      });
    return () => {
      active = false;
    };
  }, [savedOutput, directoryReady]);

  useEffect(() => {
    if (offline) return;
    return () => {
      void commands.sessionCloseTransport(sessionId).catch(() => undefined);
    };
  }, [offline, profileId, sessionId, commands]);

  useEffect(() => {
    if (offline || !appearanceReady) return;
    let active = true;
    const current = ++generation.current;
    mounted.current = true;

    void (async () => {
      try {
        await Promise.resolve();
        if (!active || !mounted.current || current !== generation.current) return;
        setState("verifying");
        setError(null);
        setHostPrompt(null);
        setCommandPrompt(null);
        setTrustError(null);
        setPassphraseError(null);
        connectSession();
      } catch (cause) {
        if (!active || !mounted.current || current !== generation.current) return;
        setState("failed");
        setError(cause instanceof Error ? cause.message : String(cause));
      } finally {
        if (active && mounted.current && current === generation.current) retrying.current = false;
      }
    })();

    return () => {
      active = false;
      mounted.current = false;
    };
  }, [connectSession, profileId, sessionId, offline, runRevision, appearanceReady]);

  const interruptTransport = (failure: boolean, message: string | null) => {
    const current = generation.current;
    localEnd.current = { state: failure ? "failed" : "closed", message };
    activity.record(localEnd.current.state);
    connectionEnded.current = true;
    currentTransport.current = null;
    setTransportId(null);
    currentPrompt.current = null;
    trusting.current = false;
    setTrustBusy(false);
    setHostPrompt(null);
    setCommandPrompt(null);
    setPassphrasePrompt(null);
    setChallenge(null);
    setChallengeError(null);
    setTransportPending(true);
    setAutomatic(false);
    setRetry(null);
    setState(failure ? "failed" : "closed");
    setError(message);
    const command = failure ? commands.sessionFailTransport : commands.sessionStopReconnecting;
    void command(sessionId)
      .then((result) => {
        if (result.status === "error") throw new Error(result.error);
      })
      .catch((cause: unknown) => {
        if (!mounted.current || current !== generation.current) return;
        setState("failed");
        setError(cause instanceof Error ? cause.message : String(cause));
        setTransportPending(false);
      });
  };
  const cancelTrust = () => interruptTransport(false, t("session.trust.cancelled"));
  const cancelCommand = () => interruptTransport(false, t("session.command.cancelled"));

  const respond = async (promptId: string, intent: SessionPreparationIntent) => {
    if (trusting.current || !mounted.current || currentPrompt.current !== promptId) return;
    const transport = currentTransport.current;
    if (!transport) return;
    const current = generation.current;
    trusting.current = true;
    setTrustBusy(true);
    setTrustError(null);
    try {
      const result = await commands.sessionRespond(sessionId, transport, promptId, intent);
      if (!mounted.current || current !== generation.current || currentPrompt.current !== promptId) return;
      if (result.status === "error") {
        if (intent.kind === "keyboardInteractive") setChallengeError(result.error);
        else if (intent.kind === "passphrase") setPassphraseError(result.error);
        else setTrustError(result.error);
        return;
      }
      trusting.current = false;
      setTrustBusy(false);
      currentPrompt.current = null;
      setHostPrompt(null);
      setCommandPrompt(null);
      setPassphrasePrompt(null);
      setChallenge(null);
      setChallengeError(null);
      setState("connecting");
    } catch (cause) {
      if (!mounted.current || current !== generation.current || currentPrompt.current !== promptId) return;
      const message = cause instanceof Error ? cause.message : String(cause);
      if (intent.kind === "keyboardInteractive") setChallengeError(message);
      else if (intent.kind === "passphrase") setPassphraseError(message);
      else setTrustError(message);
    } finally {
      if (mounted.current && current === generation.current && currentPrompt.current === promptId) {
        trusting.current = false;
        setTrustBusy(false);
      }
    }
  };
  const trustAndConnect = () => {
    if (hostPrompt) void respond(hostPrompt.promptId, { kind: "acceptHostKey" });
  };

  const reconnect = () => {
    if (closing.current || !restored) return;
    pendingShellExit.current = false;
    if (offline) {
      setOffline(false);
      setSaveError(null);
      return;
    }
    if (!mounted.current || transportPending || retrying.current || (state !== "closed" && state !== "failed")) return;
    setCloseFailed(false);
    setPolicyDenial(null);
    setRequestsOpen(false);
    if (!connecting.current) {
      retrying.current = true;
      setTransportPending(true);
      setRunRevision((revision) => revision + 1);
      return;
    }
    retrying.current = true;
    localEnd.current = null;
    connectionEnded.current = false;
    setTransportPending(true);
    trusting.current = false;
    setTrustBusy(false);
    setHostPrompt(null);
    setCommandPrompt(null);
    setError(null);
    currentPrompt.current = null;
    setPassphrasePrompt(null);
    setChallenge(null);
    setChallengeError(null);
    setContext(null);
    setState("verifying");
    void commands
      .sessionRetryTransport(sessionId)
      .then((result) => {
        if (!mounted.current || result.status !== "error") return;
        setState("failed");
        setError(result.error);
        setTransportPending(false);
      })
      .catch((cause: unknown) => {
        if (!mounted.current) return;
        setState("failed");
        setError(cause instanceof Error ? cause.message : String(cause));
        setTransportPending(false);
      })
      .finally(() => {
        retrying.current = false;
      });
  };

  const cancelPassphrase = () => interruptTransport(false, t("session.passphrase.cancelled"));

  const connectionStatus =
    state === "verifying"
      ? t("session.verifying")
      : state === "command"
        ? t("session.command.reviewing")
        : state === "trusting"
          ? t(
              hostKey?.changed
                ? "session.trust.changedTitle"
                : hostKey?.review
                  ? "session.trust.reviewTitle"
                  : "session.firstConnection",
            )
          : state === "keyboardInteractive"
            ? t("session.interactive.status")
            : state === "passphrase"
              ? t("session.passphrase.status")
              : state === "reconnecting"
                ? retry
                  ? t("session.reconnecting.wait", { attempt: retry.attempt, seconds: retry.delaySeconds })
                  : t("session.reconnecting")
                : state === "connecting"
                  ? t("session.connecting")
                  : state === "connected"
                    ? t("session.connected")
                    : state === "closed"
                      ? t("session.closed")
                      : t("session.failed");

  const status = offline ? t("session.output.offline") : connectionStatus;
  const splitHint = offline ? t("panes.offline") : (splitIssue ?? (closingView ? t("panes.closing") : undefined));
  const face = sessionFaces[state];
  const identity = context?.target ? sshEndpoint(context.address, context.port, context.username, true) : label;
  const jumpNames = verified
    .filter((event) => !event.context.target)
    .map((event) => event.context.host)
    .join(" → ");
  const route = jumpNames ? t("session.route.via", { hosts: jumpNames }) : t("session.route.current");
  const compareSource = useMemo<ComparisonPeer | null>(
    () =>
      state === "connected" && !offline && !closingView && transportId && targetKind === "personal" && context?.target
        ? {
            sessionId,
            transportId,
            hostId: context.hostId,
            host: context.host,
            endpoint: sshEndpoint(context.address, context.port, context.username, true),
            route,
          }
        : null,
    [closingView, context, offline, route, sessionId, state, targetKind, transportId],
  );
  useLayoutEffect(() => {
    reportComparison.current?.(compareSource);
  }, [compareSource]);
  const comparison = compareSource ? { source: compareSource, peers: comparisonPeers } : undefined;
  const currentPath = active && state === "connected" && !closingView && transportId ? selectedPath : null;
  const livePathAction = active && state === "connected" && transportId === pathAction?.transport ? pathAction : null;
  const queue = transfers.snapshot;
  const downloadDisabled = !queue || queue.pickerBusy || queue.outstanding >= queue.capacity;
  const downloadSelection = () => {
    if (
      !livePathAction ||
      downloadDisabled ||
      !selected.current ||
      livePathAction.transport !== currentTransport.current ||
      closing.current ||
      connectionEnded.current
    )
      return;
    const requestId = crypto.randomUUID();
    reportEnqueue({ requestId, phase: "started", issue: null });
    void commands
      .sessionEnqueueDownload(
        sessionId,
        livePathAction.transport,
        livePathAction.entry.path,
        locale === "zh-Hans" ? "zh-Hans" : "en",
      )
      .then((result) =>
        reportEnqueue({ requestId, phase: "settled", issue: result.status === "error" ? result.error : null }),
      )
      .catch(() => reportEnqueue({ requestId, phase: "settled", issue: "transferFailed" }));
  };
  const openPath = (kind: "compare" | "preview") => {
    if (currentPath && transportId && currentTransport.current === transportId && !connectionEnded.current) {
      setPathAction({ kind, transport: transportId, entry: currentPath });
    }
  };
  const locatePath = () => {
    if (!currentPath || currentTransport.current !== transportId || connectionEnded.current) return;
    const path = currentPath.path.slice(0, Math.max(1, currentPath.path.lastIndexOf(47)));
    const label = new TextDecoder().decode(Uint8Array.from(path));
    setFileReveal({ directory: { label, path }, file: currentPath.path });
    changeFilesOpen(true);
  };
  const copyPath = async () => {
    if (!currentPath) return;
    setInputIssue(null);
    try {
      await navigator.clipboard.writeText(currentPath.text);
    } catch {
      if (selected.current) setInputIssue("session.clipboardUnavailable");
    }
  };
  const unknownTransfer = transfers.snapshot?.items.some((item) => item.state === "unknown") ?? false;
  const transferCleanup =
    transfers.snapshot?.items.some((item) => item.stagingMayRemain) ||
    transfers.snapshot?.recent.some((item) => item.stagingMayRemain);
  return (
    <section
      className="@container flex h-full min-h-0 flex-col bg-background text-foreground"
      aria-labelledby={titleId}
      onKeyDownCapture={(event) => {
        if (
          !active ||
          event.defaultPrevented ||
          event.nativeEvent.isComposing ||
          event.nativeEvent.keyCode === 229 ||
          !event.currentTarget.contains(event.target as Node)
        )
          return;
        if (
          event.target === terminal.current &&
          !event.altKey &&
          (mac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey)
        ) {
          const larger = event.key === "+" || event.key === "=";
          const smaller = event.key === "-" && !event.shiftKey;
          if (larger || smaller || (event.key === "0" && !event.shiftKey)) {
            event.preventDefault();
            event.stopPropagation();
            adjustFont(larger ? 1 : smaller ? -1 : 0);
            return;
          }
        }
        const modifier = mac
          ? event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey
          : event.ctrlKey && event.shiftKey && !event.metaKey && !event.altKey;
        if (modifier && event.key.toLowerCase() === "f") {
          event.preventDefault();
          event.stopPropagation();
          openFind();
        }
      }}
    >
      <header className="relative flex shrink-0 flex-wrap items-center gap-x-2 px-3 py-1" data-session-header>
        <div className="flex min-w-0 flex-1 basis-24 items-center gap-2" inert={findOpen}>
          {ringing ? (
            <Bell aria-hidden="true" className="size-[1.55rem] shrink-0 text-primary" />
          ) : (
            <HostEgg seed={profileId} size="1.55rem" mood={face.mood} active={face.active} attention={face.attention} />
          )}
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2">
            <h2 id={titleId} className="ui-display sr-only">
              {label}
            </h2>
            {!offline &&
            (verified.length > 0 || !!retry || state === "connected" || state === "closed" || state === "failed") ? (
              <button
                type="button"
                ref={detailsButton}
                aria-label={t("session.details.open")}
                aria-description={identity}
                title={identity}
                className="inline-flex h-4 min-w-0 items-center truncate rounded font-mono text-xs font-medium leading-4 underline decoration-border underline-offset-4 hover:decoration-primary"
                onClick={() => setDetailsOpen(true)}
              >
                {identity}
              </button>
            ) : (
              <span
                className="inline-flex h-4 min-w-0 items-center truncate font-mono text-xs font-medium leading-4"
                title={identity}
              >
                {identity}
              </span>
            )}
            {context?.target && context.environment ? (
              <bdi
                className="inline-flex h-4 max-w-full items-center truncate text-xs leading-4 text-muted-foreground"
                title={context.environment}
              >
                {context.environment}
              </bdi>
            ) : null}
            {target.kind !== "personal" ? (
              <span className="inline-flex h-4 max-w-full items-center truncate text-xs leading-4 text-muted-foreground">
                {t("teams.title")} · {target.source.organizationId}
              </span>
            ) : null}
            <p
              className="m-0 inline-flex h-4 min-w-0 items-center gap-1 text-xs leading-4 text-muted-foreground"
              role="status"
            >
              <span
                aria-hidden="true"
                className={`size-1.5 shrink-0 rounded-full ${state === "connected" ? "bg-primary" : state === "failed" ? "bg-attention" : "bg-muted-foreground"}`}
              />
              <span className="truncate" title={status}>
                {offline ? (
                  <>
                    <span aria-hidden="true">{t("session.output.readOnly")}</span>
                    <span className="sr-only">{status}</span>
                  </>
                ) : (
                  status
                )}
              </span>
              {ringing && <span className="sr-only">{t("session.bell")}</span>}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1" inert={findOpen}>
          <IconButton
            label={t("session.find.open")}
            aria-keyshortcuts={mac ? "Meta+F" : "Control+Shift+F"}
            onClick={openFind}
          >
            <Search aria-hidden="true" className="size-4" />
          </IconButton>
          {onSplit ? (
            <span className="hidden @sm:flex">
              <IconButton
                label={t("panes.right")}
                aria-description={splitHint}
                title={splitHint ?? t("panes.right")}
                disabled={!active || !!splitIssue || offline || closingView}
                onClick={() => onSplit("horizontal")}
              >
                <Columns2 aria-hidden="true" className="size-4" />
              </IconButton>
              <IconButton
                label={t("panes.below")}
                aria-description={splitHint}
                title={splitHint ?? t("panes.below")}
                disabled={!active || !!splitIssue || offline || closingView}
                onClick={() => onSplit("vertical")}
              >
                <Rows2 aria-hidden="true" className="size-4" />
              </IconButton>
            </span>
          ) : null}
          {automatic ? (
            <Button variant="ghost" onClick={() => interruptTransport(false, null)}>
              {t("session.reconnecting.stop")}
            </Button>
          ) : null}
          {state === "failed" && policyDenial ? (
            <Button
              variant="secondary"
              disabled={!active || closingView || transportPending}
              onClick={() => setRequestsOpen(true)}
            >
              {t("teams.requests.reviewAccess")}
            </Button>
          ) : null}
          {state === "closed" || state === "failed" ? (
            <Button variant="primary" disabled={transportPending || !restored || closingView} onClick={reconnect}>
              {t("session.reconnect")}
            </Button>
          ) : null}
          {active && !offline && !closingView && state === "connected" && transportId ? (
            <SessionSnippetsButton
              key={transportId}
              sessionId={sessionId}
              transportId={transportId}
              target={label}
              source={context?.source}
              getTargets={getSnippetTargets}
              onInputQueued={activity.input}
              returnInputFocus={returnInputFocus}
              canSend={() => currentTransport.current === transportId && !connectionEnded.current && !closing.current}
            />
          ) : null}
          {active && !offline && !closingView && state === "connected" && transportId && historyItems.length ? (
            <IconButton ref={historyButton} label={t("session.history.title")} onClick={() => setHistoryOpen(true)}>
              <History aria-hidden="true" className="size-4" />
            </IconButton>
          ) : null}
          {visibleTransport ? (
            <IconButton ref={batchButton} label={t("session.batch.title")} onClick={() => openBatch("")}>
              <ListChecks aria-hidden="true" className="size-4" />
            </IconButton>
          ) : null}
          {!offline &&
          !closingView &&
          (state === "connected" || !!transfers.snapshot?.items.length || !!transfers.snapshot?.recent.length) ? (
            <IconButton
              ref={filesToggle}
              label={t(filesOpen ? "session.files.close" : "session.files.open")}
              pressed={filesOpen}
              onClick={() => changeFilesOpen(!filesOpen)}
            >
              <FolderOpen aria-hidden="true" className="size-4" />
            </IconButton>
          ) : null}
          <IconButton
            label={t("session.actions")}
            aria-haspopup="menu"
            onClick={(event) =>
              menu(event, [
                ...(onSplit
                  ? [
                      {
                        label: t("panes.right"),
                        disabled: !active || !!splitIssue || offline || closingView,
                        onSelect: () => onSplit("horizontal"),
                      },
                      {
                        label: t("panes.below"),
                        disabled: !active || !!splitIssue || offline || closingView,
                        onSelect: () => onSplit("vertical"),
                      },
                    ]
                  : []),
                ...(visibleTransport && targetKind === "personal"
                  ? [
                      {
                        label: t("session.monitor.title"),
                        onSelect: () => {
                          if (selected.current && currentTransport.current === visibleTransport)
                            setMonitorTransport(visibleTransport);
                        },
                      },
                    ]
                  : []),
                ...(onOpenColors ? [{ label: t("session.colors"), onSelect: onOpenColors }] : []),
                "separator",
                {
                  label: t("session.larger"),
                  shortcut: `${shortcutModifier}+`,
                  disabled: displaySize >= 48,
                  onSelect: () => adjustFont(1),
                },
                {
                  label: t("session.smaller"),
                  shortcut: `${shortcutModifier}-`,
                  disabled: displaySize <= 8,
                  onSelect: () => adjustFont(-1),
                },
                {
                  label: t("session.resetSize", { size: normalSize }),
                  shortcut: `${shortcutModifier}0`,
                  disabled: !fontOffset,
                  onSelect: () => adjustFont(0),
                },
                "separator",
                { label: t("menu.copyAll"), onSelect: () => runClipboardAction("copyAll") },
                { label: t("menu.clear"), onSelect: () => terminal.current?.clearOutput() },
              ])
            }
          >
            <Ellipsis aria-hidden="true" className="size-4" />
          </IconButton>
          <IconButton
            label={t("session.close")}
            disabled={closingView}
            onClick={() => {
              if (registerClose) onClose();
              else
                void prepareClose().then((saved) => {
                  if (saved) {
                    closeTransport();
                    onClose();
                  }
                });
            }}
          >
            <X aria-hidden="true" className="size-4" />
          </IconButton>
        </div>
        <SessionSearch
          open={findOpen}
          active={active}
          terminal={terminal}
          input={findInput}
          onClose={() => {
            setFindOpen(false);
            if (selected.current) terminal.current?.focusInput();
          }}
        />
        {visibleTransport && monitorTransport === visibleTransport && targetKind === "personal" ? (
          <SessionMonitor
            key={visibleTransport}
            onClose={() => setMonitorTransport(null)}
            sample={async () => {
              const source = localTarget();
              if (!selected.current || source?.transportId !== visibleTransport) throw new Error("unavailable");
              const result = await commands.sessionHostSample(sessionId, visibleTransport);
              if (result.status !== "ok" || !hasBaseline(result.data) || !source.canSend())
                throw new Error("unavailable");
              return result.data;
            }}
          />
        ) : null}
        <SessionCommandHistory
          open={active && historyOpen}
          items={historyItems}
          onClose={() => setHistoryOpen(false)}
          finalFocus={() => historyButton.current}
          onInsert={async (command) => {
            const target = localTarget();
            if (!target || (await sendBatchCommand(target, new TextEncoder().encode(command))) !== "sent")
              throw new Error("insertFailed");
          }}
          onRun={(command) => {
            setHistoryOpen(false);
            openBatch(command);
          }}
          onCopy={(command) => (clipboard ?? navigator.clipboard).writeText(command)}
          onClear={() => setHistoryItems([])}
          labels={{
            title: t("session.history.title"),
            description: t("session.history.description"),
            close: t("session.history.close"),
            search: t("session.history.search"),
            searchPlaceholder: t("session.history.searchPlaceholder"),
            clear: t("session.history.clear"),
            clearTitle: t("session.history.clearTitle"),
            empty: t("session.history.empty"),
            insert: t("session.history.insert"),
            run: t("session.history.run"),
            copy: t("session.history.copy"),
            copied: t("session.history.copied"),
            recent: t("session.history.recent"),
            insertFailed: t("session.history.insertFailed"),
            copyFailed: t("session.clipboardUnavailable"),
          }}
        />
        <SessionBatchDialog
          open={!!visibleTransport && batchDraft !== null}
          initialCommand={batchDraft?.command}
          initialSessionId={sessionId}
          targets={batchDraft?.targets ?? []}
          onSent={(command, target) => target.rememberCommand?.(command)}
          onClose={() => setBatchDraft(null)}
          finalFocus={() => batchButton.current}
          send={sendBatchCommand}
          labels={{
            title: t("session.batch.title"),
            description: t("session.batch.description"),
            close: t("session.batch.close"),
            command: t("session.batch.command"),
            placeholder: t("session.batch.placeholder"),
            targets: t("session.batch.targets"),
            selectAll: t("session.batch.selectAll"),
            clearSelection: t("session.batch.clearSelection"),
            run: t("session.batch.run"),
            retry: t("session.batch.retry"),
            cancel: t("session.batch.cancel"),
            empty: t("session.batch.empty"),
            noSelection: t("session.batch.noSelection"),
            required: t("session.batch.required"),
            invalidCommand: t("session.batch.invalidCommand"),
            confirmTitle: t("session.batch.confirmTitle"),
            confirmBody: t("session.batch.confirmBody"),
            confirm: t("session.batch.confirm"),
            status: {
              pending: t("session.batch.status.pending"),
              running: t("session.batch.status.running"),
              sent: t("session.batch.status.sent"),
              failed: t("session.batch.status.failed"),
              unavailable: t("session.batch.status.unavailable"),
              unknown: t("session.batch.status.unknown"),
            },
          }}
        />
      </header>
      {justSaved && !everReady && (state === "closed" || state === "failed") ? (
        <p role="status" className="mx-4 mt-0 mb-2 text-xs text-muted-foreground">
          {t("session.savedHost")}
        </p>
      ) : null}
      {freshShell && state === "connected" ? (
        <p aria-live="polite" className="mx-4 mt-0 mb-2 text-xs text-muted-foreground">
          {t("session.reconnected.shell")}
        </p>
      ) : null}
      {active && requestsOpen && state === "failed" && policyDenial && !closingView ? (
        <TeamAccessRequests
          organizationId={policyDenial.source.organizationId}
          name={label}
          denial={{ sessionId, target: policyDenial }}
          onConnect={onConnect}
          onClose={() => setRequestsOpen(false)}
        />
      ) : null}
      <SessionForwards
        controller={forwards}
        connected={state === "connected" && transportId !== null}
        runtime={forwardRuntime}
      />
      {savedOutput && !directoryReady && profiles?.loading ? (
        <p role="status" className="mx-4 mt-0 mb-2 text-xs text-muted-foreground">
          {t("terminalProfiles.loading")}
        </p>
      ) : null}
      {!directoryReady && profiles?.issue ? (
        <div role="alert" className="mx-4 mb-2 flex flex-wrap items-center gap-2 text-sm text-attention">
          <p className="m-0">{t(`terminalProfiles.issue.${profiles.issue}`)}</p>
          <Button disabled={profiles.loading} onClick={profiles.reload}>
            {t("terminalProfiles.reload")}
          </Button>
        </div>
      ) : null}
      {profileName !== null && profiles?.directory && !namedProfile ? (
        <p className="mx-4 mt-0 mb-2 text-xs break-words text-muted-foreground">
          {t("terminalProfiles.missing", { name: profileName })}
        </p>
      ) : null}
      {saveError ? (
        <div className="mx-4 mb-2 flex flex-wrap items-center gap-2">
          <p role="alert" className="m-0 text-sm text-attention">
            {saveError === "restore"
              ? t("session.output.restoreFailed")
              : saveError === "size"
                ? t("session.output.tooLarge")
                : closeFailed
                  ? t("session.output.saveFailed")
                  : t("session.output.autoSaveFailed")}
          </p>
          {closeFailed ? (
            <Button variant="ghost" disabled={closingView} onClick={() => onClose(true)}>
              {t("session.output.closeWithoutSaving")}
            </Button>
          ) : null}
        </div>
      ) : null}
      {automatic ? (
        <p className="mx-4 mt-0 mb-2 flex flex-wrap gap-x-3 text-xs text-muted-foreground">
          <span>{t("session.reconnecting.newShell")}</span>
          {lastSeenDuringRetry !== null ? (
            <span>
              {t("session.reconnecting.lastOutput", {
                time: new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium" }).format(
                  lastSeenDuringRetry,
                ),
              })}
            </span>
          ) : null}
        </p>
      ) : null}
      {inputIssue ? (
        <div className="mx-4 mb-2 flex flex-wrap items-center gap-2">
          <p role="alert" className="m-0 min-w-0 flex-1 text-sm text-attention">
            {t(inputIssue)}
          </p>
          <Button
            variant="ghost"
            onClick={() => {
              setInputIssue(null);
              returnInputFocus();
            }}
          >
            {t("session.files.upload.dismiss")}
          </Button>
        </div>
      ) : null}
      {hasOutput && error ? (
        <p role="alert" className="mx-4 mt-0 mb-2 text-sm whitespace-pre-wrap text-attention">
          {error}
        </p>
      ) : null}
      {!filesOpen && enqueueIssue ? (
        <div role="alert" className="mx-3 mb-2 flex flex-wrap items-center gap-2 text-xs text-attention">
          <p className="m-0 min-w-0 flex-1">{t(`session.transfers.issue.${enqueueIssue}`)}</p>
          <Button variant="ghost" onClick={() => changeFilesOpen(true)}>
            {t("session.transfers.review")}
          </Button>
          <Button variant="ghost" onClick={() => setEnqueueIssue(null)}>
            {t("session.files.upload.dismiss")}
          </Button>
        </div>
      ) : null}
      {!filesOpen && transfers.snapshot && (transfers.snapshot.outstanding > 0 || transferCleanup) ? (
        <div
          role={unknownTransfer || transferCleanup ? "alert" : "status"}
          className="mx-3 mb-2 flex flex-wrap items-center gap-2 text-xs"
        >
          <p className="m-0 min-w-0 flex-1">
            {t(
              unknownTransfer
                ? "session.transfers.attentionUnknown"
                : transferCleanup
                  ? "session.transfers.attentionCleanup"
                  : "session.transfers.pending",
              { count: transfers.snapshot.outstanding },
            )}
          </p>
          <Button variant="ghost" onClick={() => changeFilesOpen(true)}>
            {t("session.transfers.review")}
          </Button>
        </div>
      ) : null}
      {uploadAttention.unknown || uploadAttention.stagingMayRemain ? (
        <div
          role="alert"
          className={`mx-3 mb-2 flex flex-wrap items-start gap-2 rounded-md border-(length:--scoplen-border-width) p-3 ${uploadAttention.unknown ? "border-attention" : "border-border"}`}
        >
          <div className="min-w-0 flex-1 text-xs">
            {uploadAttention.unknown ? (
              <p className="m-0 text-attention">{t("session.files.operation.attentionUnknown")}</p>
            ) : null}
            {uploadAttention.stagingMayRemain ? (
              <p className="m-0 mt-1 text-attention">
                {t(uploadAttention.unknown ? "session.files.upload.staging" : "session.files.upload.attentionStaging")}
              </p>
            ) : null}
          </div>
          {state === "connected" && !offline && !closingView && !filesOpen ? (
            <Button variant="ghost" className="shrink-0 px-2" onClick={() => changeFilesOpen(true)}>
              {t("session.files.open")}
            </Button>
          ) : null}
          <Button variant="ghost" className="shrink-0 px-2" onClick={() => setUploadAttention(dismissUploadAttention)}>
            {t("session.files.upload.dismiss")}
          </Button>
        </div>
      ) : null}
      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        <div className="min-h-0 min-w-0 flex-1 px-3 pb-3">
          <div
            className="relative h-full min-h-0 overflow-hidden rounded-xl border-(length:--scoplen-border-width) border-border p-3 shadow-(--scoplen-shadow-card) transition-colors duration-(--duration-state)"
            style={{ background: colors.background }}
          >
            <div
              className="relative h-full min-h-0"
              onContextMenu={(event) =>
                menu(event, [
                  ...(currentPath
                    ? [
                        { label: t("compare.previewSelection"), onSelect: () => openPath("preview") },
                        ...(comparison ? [{ label: t("compare.title"), onSelect: () => openPath("compare") }] : []),
                        { label: t("session.path.locate"), onSelect: locatePath },
                        { label: t("session.path.copy"), onSelect: () => void copyPath() },
                        "separator" as const,
                      ]
                    : []),
                  {
                    label: t("menu.copy"),
                    shortcut: `${shortcutModifier}C`,
                    onSelect: () => runClipboardAction("copySelection"),
                  },
                  {
                    label: t("menu.paste"),
                    shortcut: `${shortcutModifier}V`,
                    disabled: state !== "connected",
                    onSelect: () => runClipboardAction("paste"),
                  },
                  "separator",
                  { label: t("menu.copyAll"), onSelect: () => runClipboardAction("copyAll") },
                  { label: t("menu.clear"), onSelect: () => terminal.current?.clearOutput() },
                  ...(onOpenColors
                    ? ["separator" as const, { label: t("session.colors"), onSelect: onOpenColors }]
                    : []),
                ])
              }
            >
              <Terminal
                ref={terminal}
                source={source}
                sink={state === "connected" ? inputSink : null}
                readOnly={offline || closingView || state !== "connected"}
                aria-label={t("session.output")}
                className={`h-full min-h-0 transition-opacity duration-(--duration-overlay) ${state === "connected" || hasOutput ? "opacity-100" : "opacity-40"}`}
                profile={terminalProfile}
                clipboard={clipboard}
                reviewPaste={reviewPaste}
                onTerminalScrollback={setLinesBelow}
                onTerminalBell={
                  bellOwner
                    ? () => {
                        if (currentTransport.current === bellOwner && !closing.current && !connectionEnded.current)
                          setBellFor(bellOwner);
                      }
                    : undefined
                }
                onTerminalResize={(next) => {
                  size.current = next;
                  if (state === "connected") sendSize();
                }}
                onTerminalSelection={onTerminalSelection}
                onTerminalError={(terminalError) => {
                  if (!mounted.current) return;
                  if (terminalError instanceof TerminalBoundsError) {
                    if (terminalError.kind === "input") setInputIssue("session.inputTooLarge");
                    return;
                  }
                  if (terminalError.code === "clipboard") {
                    setInputIssue("session.clipboardUnavailable");
                    return;
                  }
                  if (localEnd.current) return;
                  interruptTransport(
                    true,
                    terminalError.code === "backpressure" ? t("session.inputQueueFull") : terminalError.message,
                  );
                }}
              />
              {linesBelow > 0 && hasOutput ? (
                <Button
                  variant="secondary"
                  className="absolute right-4 bottom-1 z-10 h-8 px-2 text-xs shadow-(--scoplen-shadow-popover)"
                  onClick={() => {
                    terminal.current?.scrollToBottom();
                    returnInputFocus();
                  }}
                >
                  <ArrowDown aria-hidden="true" className="size-3.5" />
                  {t("session.output.latest", { count: linesBelow })}
                </Button>
              ) : null}
              {currentPath ? (
                <div
                  className="absolute top-1 right-1 z-10 flex max-w-full flex-wrap gap-1 rounded-md border border-border bg-raised p-1 shadow-(--scoplen-shadow-popover)"
                  onPointerDown={(event) => {
                    if (event.pointerType === "mouse") event.preventDefault();
                  }}
                >
                  <Button variant="ghost" className="h-8 px-2 text-xs" onClick={() => openPath("preview")}>
                    {t("compare.previewSelection")}
                  </Button>
                  {comparison ? (
                    <Button variant="secondary" className="h-8 px-2 text-xs" onClick={() => openPath("compare")}>
                      {t("compare.title")}
                    </Button>
                  ) : null}
                </div>
              ) : null}
              {state !== "connected" && !hasOutput ? (
                <Stage state={state} seed={profileId} label={label} status={status} error={error} context={context} />
              ) : null}
            </div>
          </div>
        </div>
        {filesOpen && !offline && !closingView ? (
          <SessionFiles
            key={transportId ?? "disconnected"}
            sessionId={sessionId}
            transportId={state === "connected" ? transportId : null}
            connectionLabel={context?.target ? identity : label}
            comparison={comparison}
            initialDirectory={initialDirectory}
            reveal={fileReveal}
            onDirectoryChange={changeFilesDirectory}
            onInsertPath={visibleTransport && targetKind === "personal" ? insertPath : undefined}
            active={active}
            queue={transfers.snapshot}
            queueIssue={enqueueIssue ?? transfers.issue}
            onEnqueueFeedback={reportEnqueue}
            onClose={() => {
              changeFilesOpen(false);
              filesToggle.current?.focus();
            }}
            onFileOutcome={reportFileOutcome}
          />
        ) : null}
      </div>
      {pasteContents !== null && visibleTransport ? (
        <Confirm
          open
          title={t("session.paste.title")}
          body={
            <>
              <p className="mt-0 mb-3 text-balance wrap-anywhere">
                {t("session.paste.target", { connection: identity })}
              </p>
              <TextAreaField
                label={t("session.paste.text")}
                rows={6}
                spellCheck={false}
                value={pasteContents.text}
                error={pasteContents.issue ? t(pasteContents.issue) : undefined}
                onChange={(event) => {
                  const text = event.target.value;
                  setPasteContents({ text, issue: pasteIssue(text) });
                }}
              />
              <p aria-live="polite" className="m-0 mt-2 text-xs text-muted-foreground">
                {pasteLines === 1 ? t("session.paste.oneLine") : t("session.paste.lines", { count: pasteLines })}
              </p>
            </>
          }
          confirmLabel={t("menu.paste")}
          cancelLabel={t("add.cancel")}
          confirmDisabled={!pasteContents.text || !!pasteContents.issue}
          onConfirm={() => {
            const issue = pasteIssue(pasteContents.text);
            if (issue) {
              setPasteContents({ ...pasteContents, issue });
              return;
            }
            finishPasteReview(pasteContents.text);
          }}
          onOpenChange={(open) => {
            if (!open) finishPasteReview(null);
          }}
          finalFocus={returnInputFocus}
        />
      ) : null}
      {livePathAction?.kind === "preview" && transportId ? (
        <SessionFilePreview
          sessionId={sessionId}
          transportId={transportId}
          connectionLabel={identity}
          entry={livePathAction.entry}
          comparison={comparison}
          onDownload={downloadSelection}
          downloadDisabled={downloadDisabled}
          finalFocus={returnInputFocus}
          onClose={() => setPathAction(null)}
        />
      ) : null}
      {livePathAction?.kind === "compare" && comparison ? (
        <SessionFileComparison
          {...comparison}
          path={livePathAction.entry.path}
          finalFocus={returnInputFocus}
          onClose={() => {
            setPathAction(null);
            returnInputFocus();
          }}
        />
      ) : null}
      <TrustDialog
        finalFocus={returnInputFocus}
        active={active}
        prompt={hostPrompt}
        busy={trustBusy}
        error={trustError}
        onAccept={trustAndConnect}
        onCancel={cancelTrust}
      />
      <Dialog
        finalFocus={returnInputFocus}
        open={active && commandPrompt !== null}
        onOpenChange={(open) => {
          if (!open && active) cancelCommand();
        }}
        title={t("session.command.title")}
        description={t("session.command.body")}
        closeLabel={t("session.trust.cancel")}
        footer={
          <>
            <Button variant="ghost" onClick={cancelCommand}>
              {t("session.trust.cancel")}
            </Button>
            <Button
              variant="primary"
              busy={trustBusy}
              onClick={() => {
                if (commandPrompt) void respond(commandPrompt.promptId, { kind: "acceptCommand" });
              }}
            >
              {t("session.command.run")}
            </Button>
          </>
        }
      >
        {commandPrompt ? (
          <div className="space-y-4 text-sm">
            <HopIdentity context={commandPrompt.context} />
            <dl className="space-y-3">
              <div>
                <dt className="text-muted-foreground">{t("session.command.program")}</dt>
                <dd className="m-0 break-all font-mono select-text">{commandPrompt.program}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t("session.command.arguments")}</dt>
                <dd className="m-0">
                  <ol className="list-inside list-decimal space-y-1 p-0">
                    {commandPrompt.arguments.map((argument, index) => (
                      <li key={index} className="break-all font-mono select-text">
                        {JSON.stringify(argument)}
                      </li>
                    ))}
                  </ol>
                </dd>
              </div>
            </dl>
            {trustError ? (
              <p role="alert" className="text-attention">
                {trustError}
              </p>
            ) : null}
          </div>
        ) : null}
      </Dialog>
      <Dialog
        open={active && detailsOpen}
        finalFocus={detailsButton}
        onOpenChange={setDetailsOpen}
        title={t("session.details.title")}
        closeLabel={t("session.details.close")}
        footer={null}
      >
        <div className="space-y-6">
          {verified.map((hop) => (
            <section key={hop.context.position} aria-label={hop.context.host}>
              <HopIdentity context={hop.context} />
              <dl className="mb-4 grid gap-3 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t("session.trust.algorithm")}</dt>
                  <dd className="m-0 mt-1 font-mono">{hop.algorithm}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t("session.trust.fingerprint")}</dt>
                  <dd className="m-0 mt-1 break-all font-mono select-text">{hop.fingerprint}</dd>
                </div>
              </dl>
              <TrustSourceDetails source={hop.source} />
            </section>
          ))}
          {active && detailsOpen ? <SessionDiagnostics activity={activity} /> : null}
        </div>
      </Dialog>
      {challenge ? (
        <InteractiveDialog
          finalFocus={returnInputFocus}
          key={challenge.promptId}
          active={active}
          challenge={challenge}
          busy={trustBusy}
          error={challengeError}
          onCancel={() => interruptTransport(false, t("session.interactive.cancelled"))}
          onAnswer={(answers) => void respond(challenge.promptId, { kind: "keyboardInteractive", answers })}
        />
      ) : null}
      <PassphraseDialog
        finalFocus={returnInputFocus}
        active={active}
        promptId={passphrasePrompt}
        context={context}
        busy={trustBusy}
        error={passphraseError}
        onCancel={cancelPassphrase}
        onPassphrase={(value) => {
          if (!value) {
            setPassphraseError(t("session.passphrase.required"));
            return;
          }
          if (passphrasePrompt) void respond(passphrasePrompt, { kind: "passphrase", value });
        }}
      />
    </section>
  );
}

/**
 * What covers the terminal until it is in use: while connecting, the mark
 * and the host's egg at either end of a route with a dot traveling along it;
 * once the session is closed, the egg asleep; when it failed, the egg in the
 * attention color with the reason. The terminal stays mounted underneath.
 */
function Stage({
  state,
  seed,
  label,
  status,
  error,
  context,
}: {
  state: Exclude<SessionState, "connected">;
  seed: string;
  label: string;
  status: string;
  error: string | null;
  context: PreparationContext | null;
}) {
  const working =
    state === "verifying" ||
    state === "connecting" ||
    state === "reconnecting" ||
    state === "trusting" ||
    state === "command" ||
    state === "passphrase" ||
    state === "keyboardInteractive";
  return (
    <div className="absolute inset-0 grid place-items-center bg-[color-mix(in_srgb,var(--background)_78%,transparent)] px-6 backdrop-blur-[3px]">
      <div className="scoplen-rise flex w-full min-w-0 max-w-md flex-col items-center text-center">
        {working ? (
          <div aria-hidden="true" className="flex items-center gap-3">
            <Mark size="2.5rem" mood="awake" look={{ x: 1, y: 0 }} className="text-foreground" />
            <span className="scoplen-route relative h-0.5 w-28 rounded-full bg-border-strong sm:w-40" />
            <HostEgg seed={seed} size="2.5rem" mood="awake" active />
          </div>
        ) : (
          <HostEgg
            seed={seed}
            size="3.5rem"
            mood={state === "failed" ? "low" : "closed"}
            attention={state === "failed"}
            className={state === "failed" ? "" : "text-egg"}
          />
        )}
        <p className="mt-5 mb-0 font-mono text-sm text-foreground">{label}</p>
        <p className="mt-1 mb-0 text-sm text-muted-foreground">{status}</p>
        {state === "connecting" && context && context.total > 1 ? (
          <div className="mt-4 w-full">
            <HopIdentity context={context} />
          </div>
        ) : null}
        {error ? (
          <p role="alert" className="mt-4 mb-0 text-sm whitespace-pre-wrap text-attention">
            {error}
          </p>
        ) : null}
      </div>
    </div>
  );
}
