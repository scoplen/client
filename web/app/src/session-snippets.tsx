// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field, IconButton, Select, TextAreaField, Checkbox, SearchField } from "@scoplen/ui";
import { ArrowLeft, Braces, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";
import type {
  PreparedSnippet,
  PreparedTeamSnippet,
  SnippetInput,
  SnippetIssue,
  SnippetVariableInput,
  SnippetView,
  TeamSnippetLibrary,
  TeamSshSource,
} from "./ipc/bindings";
import { useStoreChanges } from "./ipc/store-events";

type Mode = "library" | "edit" | "values" | "preview" | "delete" | "results";
type DraftVariable = SnippetVariableInput & { key: string };

export interface SnippetTarget {
  sessionId: string;
  transportId: string;
  target: string;
  source?: TeamSshSource | null;
  location?: { tab: number; pane: number };
  canSend: () => boolean;
  onInputQueued?: (bytes: number) => void;
  rememberCommand?: (command: string) => void;
}

type TargetOutcome = "pending" | "sent" | "notSent" | "unknown";
const targetKey = (target: SnippetTarget) => JSON.stringify([target.sessionId, target.transportId]);
const sameSource = (left: TeamSshSource | null | undefined, right: TeamSshSource | null | undefined) =>
  !!left &&
  !!right &&
  left.origin === right.origin &&
  left.accountId === right.accountId &&
  left.deviceId === right.deviceId &&
  left.organizationId === right.organizationId;

export function SessionSnippetsButton(props: Omit<Parameters<typeof SessionSnippets>[0], "onClose" | "finalFocus">) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  return (
    <>
      <IconButton label={t("snippets.open")} ref={opener} onClick={() => setOpen(true)}>
        <Braces aria-hidden="true" className="size-4" />
      </IconButton>
      {open ? <SessionSnippets {...props} onClose={() => setOpen(false)} finalFocus={() => opener.current} /> : null}
    </>
  );
}

/** Mounted only for one active, ready session transport; its parent owns that boundary. */
export function SessionSnippets({
  sessionId,
  transportId,
  target,
  onClose,
  canSend,
  finalFocus,
  returnInputFocus,
  getTargets,
  onInputQueued,
  source,
}: {
  sessionId: string;
  transportId: string;
  target: string;
  onClose: () => void;
  canSend: () => boolean;
  finalFocus?: () => HTMLButtonElement | null;
  returnInputFocus?: () => boolean;
  getTargets?: () => SnippetTarget[];
  onInputQueued?: (bytes: number) => void;
  source?: TeamSshSource | null;
}) {
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [items, setItems] = useState<SnippetView[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [issue, setIssue] = useState<SnippetIssue | null>(null);
  const [mode, setMode] = useState<Mode>("library");
  const [selected, setSelected] = useState<SnippetView | null>(null);
  const [draft, setDraft] = useState<SnippetInput | null>(null);
  const [variables, setVariables] = useState<DraftVariable[]>([]);
  const [values, setValues] = useState<Record<string, string>>({});
  const [prepared, setPrepared] = useState<PreparedSnippet | null>(null);
  const [librarySource, setLibrarySource] = useState<"personal" | "team">("personal");
  const [teamLibrary, setTeamLibrary] = useState<TeamSnippetLibrary | null>(null);
  const [teamPrepared, setTeamPrepared] = useState<PreparedTeamSnippet | null>(null);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [targets, setTargets] = useState<SnippetTarget[]>([]);
  const [chosen, setChosen] = useState<string[]>([]);
  const [reviewed, setReviewed] = useState<SnippetTarget[]>([]);
  const [outcomes, setOutcomes] = useState<TargetOutcome[]>([]);
  const [targetIssue, setTargetIssue] = useState<"empty" | "limit" | "duplicate" | "unavailable" | null>(null);
  const alive = useRef(false);
  const returningToTerminal = useRef(false);
  const inFlight = useRef(false);
  const listRevision = useRef(0);
  const selectionRevision = useRef(0);
  const teamFence = useRef<string | null>(null);
  const teamSelected = librarySource === "team";
  const sourceKey = source
    ? JSON.stringify([source.origin, source.accountId, source.deviceId, source.organizationId])
    : "";
  const sourceOwner = useRef(sourceKey);
  const formId = useId();

  const library = useCallback(() => {
    selectionRevision.current++;
    setMode("library");
    setSelected(null);
    setDraft(null);
    setVariables([]);
    setPrepared(null);
    setTeamPrepared(null);
    setTargets([]);
    setChosen([]);
    setReviewed([]);
    setOutcomes([]);
    setTargetIssue(null);
    setValues({});
    setIssue(null);
  }, []);

  useEffect(() => {
    if (sourceOwner.current === sourceKey) return;
    sourceOwner.current = sourceKey;
    setQuery("");
    library();
    listRevision.current++;
    teamFence.current = null;
    setTeamLibrary(null);
    setItems([]);
    setLibrarySource("personal");
    setLoading(true);
  }, [sourceKey, library]);

  const reload = useCallback(() => {
    const revision = ++listRevision.current;
    if (teamSelected) {
      return commands
        .teamSnippets({ sessionId, transportId })
        .then(
          (result) => {
            if (!alive.current || revision !== listRevision.current) return;
            if (result.status === "ok") {
              const next = result.data.fence ? JSON.stringify(result.data.fence) : null;
              if (teamFence.current !== null && teamFence.current !== next) library();
              teamFence.current = next;
              setTeamLibrary(result.data);
              setItems(result.data.snippets);
            } else {
              library();
              teamFence.current = null;
              setTeamLibrary(null);
              setItems([]);
              setIssue(result.error);
            }
          },
          () => {
            if (!alive.current || revision !== listRevision.current) return;
            library();
            teamFence.current = null;
            setTeamLibrary(null);
            setItems([]);
            setIssue({ kind: "storage" });
          },
        )
        .finally(() => {
          if (alive.current && revision === listRevision.current) setLoading(false);
        });
    }
    return commands
      .snippetsList()
      .then(
        (result) => {
          if (!alive.current || revision !== listRevision.current) return;
          if (result.status === "ok") setItems(result.data);
          else setIssue(result.error);
        },
        () => {
          if (alive.current && revision === listRevision.current) setIssue({ kind: "storage" });
        },
      )
      .finally(() => {
        if (alive.current && revision === listRevision.current) setLoading(false);
      });
  }, [commands, teamSelected, sessionId, transportId, library]);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  useEffect(() => {
    void reload();
  }, [reload, sourceKey]);
  useEffect(() => {
    if (!teamSelected) return;
    let reading = false;
    const timer = setInterval(() => {
      if (reading) return;
      reading = true;
      void reload().finally(() => {
        reading = false;
      });
    }, 2000);
    return () => clearInterval(timer);
  }, [reload, teamSelected]);
  useStoreChanges(["snippet"], () => {
    if (!teamSelected) void reload();
  });

  const run = async (operation: () => Promise<void>) => {
    if (inFlight.current) return;
    inFlight.current = true;
    const revision = selectionRevision.current;
    setBusy(true);
    setIssue(null);
    try {
      await operation();
    } catch {
      if (alive.current && revision === selectionRevision.current) setIssue({ kind: "storage" });
    } finally {
      inFlight.current = false;
      if (alive.current) setBusy(false);
    }
  };
  const edit = (snippet: SnippetView | null) => {
    setSelected(snippet);
    setDraft(
      snippet
        ? { name: snippet.name, template: snippet.template, variables: [], tags: snippet.tags, folder: snippet.folder }
        : { name: "", template: "", variables: [], tags: [], folder: null },
    );
    setVariables((snippet?.variables ?? []).map((variable) => ({ ...variable, key: crypto.randomUUID() })));
    setIssue(null);
    setMode("edit");
  };
  const save = () => {
    if (!draft) return;
    void run(async () => {
      const input = {
        ...draft,
        variables: variables.map(({ name, kind, default: fallback, choices }) => ({
          name,
          kind,
          default: fallback,
          choices,
        })),
      };
      const result = selected
        ? await commands.snippetsUpdate(selected.id, input)
        : await commands.snippetsCreate(input);
      if (!alive.current) return;
      if (result.status === "error") setIssue(result.error);
      else {
        setQuery("");
        library();
        await reload();
      }
    });
  };
  const choose = (snippet: SnippetView) => {
    setSelected(snippet);
    setValues(
      Object.fromEntries(
        snippet.variables
          .filter((variable) => variable.kind === "text" || (variable.kind !== "secret" && variable.default !== null))
          .map((variable) => [variable.name, variable.default ?? ""]),
      ),
    );
    setPrepared(null);
    const current = { sessionId, transportId, target, canSend, source, onInputQueued };
    setTargets(
      (getTargets?.() ?? [current]).filter(
        (candidate) => candidate.canSend() && (!teamSelected || sameSource(candidate.source, teamLibrary?.source)),
      ),
    );
    setChosen([targetKey(current)]);
    setReviewed([]);
    setOutcomes([]);
    setTargetIssue(null);
    setIssue(null);
    setMode("values");
  };
  const prepare = () => {
    if (!selected || selected.readOnly) return;
    const selectedTargets = targets.filter((candidate) => chosen.includes(targetKey(candidate)));
    const keys = selectedTargets.map(targetKey);
    const problem = !selectedTargets.length
      ? "empty"
      : selectedTargets.length > 64
        ? "limit"
        : new Set(keys).size !== keys.length
          ? "duplicate"
          : selectedTargets.some((candidate) => !candidate.canSend())
            ? "unavailable"
            : null;
    setTargetIssue(problem);
    if (problem) return;
    const revision = selectionRevision.current;
    void run(async () => {
      if (teamSelected) {
        if (!teamLibrary?.fence) return;
        const result = await commands.prepareTeamSnippet(
          { sessionId, transportId },
          teamLibrary.fence,
          selected.id,
          values,
          selectedTargets.map(({ sessionId, transportId }) => ({ sessionId, transportId })),
        );
        if (!alive.current || revision !== selectionRevision.current) return;
        if (result.status === "error") setIssue(result.error);
        else {
          setTeamPrepared(result.data);
          setPrepared(result.data.snippet);
          setReviewed(selectedTargets);
          setMode("preview");
        }
        return;
      }
      const result = await commands.snippetsPrepare(selected.id, values);
      if (!alive.current || revision !== selectionRevision.current) return;
      if (result.status === "error") setIssue(result.error);
      else if (result.data.snippetId !== selected.id) setIssue({ kind: "invalidId" });
      else if (/[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(result.data.command)) setIssue({ kind: "invalidTemplate" });
      else {
        setPrepared(result.data);
        setReviewed(selectedTargets);
        setMode("preview");
      }
    });
  };
  const canInsert =
    !teamSelected &&
    !teamPrepared &&
    !source &&
    reviewed.length === 1 &&
    !reviewed[0]?.source &&
    reviewed[0]?.sessionId === sessionId &&
    reviewed[0].transportId === transportId;
  const send = (action: "send" | "insert") => {
    if (!prepared || !reviewed.length) return;
    if (action === "insert" && !canInsert) return;
    if (teamSelected && !teamPrepared) return;
    if (!canSend()) return onClose();
    const revision = selectionRevision.current;
    void run(async () => {
      const data = Array.from(
        new TextEncoder().encode(action === "insert" ? prepared.command : prepared.command + "\r"),
      );
      setPrepared(null);
      setTeamPrepared(null);
      setValues({});
      setMode("results");
      setOutcomes(reviewed.map(() => "pending"));
      for (const [index, candidate] of reviewed.entries()) {
        if (!alive.current || revision !== selectionRevision.current) return;
        if (!canSend()) return onClose();
        let outcome: TargetOutcome = "notSent";
        if (candidate.canSend()) {
          if (teamSelected && teamPrepared) {
            const result = await commands.sendTeamSnippet(teamPrepared, index).catch(() => null);
            if (!alive.current || revision !== selectionRevision.current) return;
            if (result?.status === "ok" && result.data === "invalidated") {
              library();
              void reload();
              return;
            }
            outcome = result?.status === "ok" ? (result.data === "sent" ? "sent" : "notSent") : "unknown";
          } else {
            // A failure after invocation cannot prove whether input reached the queue.
            const result = await commands
              .sessionInput(candidate.sessionId, candidate.transportId, data)
              .catch(() => ({ status: "error" as const }));
            outcome = result.status === "ok" ? "sent" : "unknown";
            if (outcome === "sent" && candidate.canSend()) candidate.onInputQueued?.(data.length);
          }
        }
        if (!alive.current || revision !== selectionRevision.current) return;
        if (!canSend()) return onClose();
        if (action === "insert" && outcome === "sent") {
          returningToTerminal.current = true;
          onClose();
          return;
        }
        setOutcomes((current) => current.map((value, position) => (position === index ? outcome : value)));
      }
    });
  };
  const remove = () => {
    if (!selected || selected.readOnly) return;
    void run(async () => {
      const result = await commands.snippetsDelete(selected.id);
      if (!alive.current) return;
      if (result.status === "error") setIssue(result.error);
      else {
        library();
        await reload();
      }
    });
  };
  const updateVariable = (key: string, patch: Partial<SnippetVariableInput>) =>
    setVariables((current) => current.map((variable) => (variable.key === key ? { ...variable, ...patch } : variable)));
  const valueOf = (name: string) => (Object.hasOwn(values, name) ? values[name] : undefined);
  const issueText = (value: SnippetIssue) =>
    t(`snippets.issue.${value.kind}`, { name: "name" in value ? value.name : "" });
  const error = issue ? issueText(issue) : null;
  const location = (candidate: SnippetTarget) =>
    candidate.location ? t("snippets.location", candidate.location) : t("snippets.current");
  const terms = query.trim().normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
  const matches =
    mode === "library" && terms.length
      ? items.filter((snippet) => {
          const metadata = [snippet.name, snippet.folder, ...snippet.tags].join(" ").normalize("NFKC").toLowerCase();
          return terms.every((term) => metadata.includes(term));
        })
      : items;

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={t(mode === "edit" ? "snippets.editor" : mode === "preview" ? "snippets.preview" : "snippets.title")}
      description={t("snippets.target", { target })}
      closeLabel={t("snippets.close")}
      finalFocus={() => {
        if (returningToTerminal.current && returnInputFocus && canSend()) return returnInputFocus();
        return finalFocus?.() ?? true;
      }}
      footer={
        <>
          {mode === "library" ? (
            <IconButton
              label={t(teamSelected ? "snippets.team.refresh" : "snippets.refresh")}
              disabled={busy || loading}
              className="self-center"
              onClick={() =>
                void run(async () => {
                  if (!teamSelected || !source) return reload();
                  library();
                  teamFence.current = null;
                  setItems([]);
                  setTeamLibrary(null);
                  setRefreshFailed(false);
                  const result = await commands.refreshTeamAssets(source.organizationId);
                  if (!alive.current) return;
                  setRefreshFailed(result.status === "error");
                  await reload();
                })
              }
            >
              <RefreshCw aria-hidden="true" className="size-4" />
            </IconButton>
          ) : mode === "preview" ? (
            <IconButton className="mr-auto self-center" label={t("snippets.back")} disabled={busy} onClick={library}>
              <ArrowLeft aria-hidden="true" className="size-4" />
            </IconButton>
          ) : (
            <Button variant="ghost" disabled={busy} onClick={library}>
              {t("snippets.back")}
            </Button>
          )}
          {mode === "library" && !teamSelected ? (
            <Button className="gap-1.5" variant="primary" disabled={busy || loading} onClick={() => edit(null)}>
              <Plus aria-hidden="true" className="size-4" /> {t("snippets.add")}
            </Button>
          ) : null}
          {mode === "edit" ? (
            <Button variant="primary" type="submit" form={formId} busy={busy}>
              {t("snippets.save")}
            </Button>
          ) : null}
          {mode === "values" && !selected?.readOnly && !selected?.issue ? (
            <Button variant="primary" type="submit" form={formId} busy={busy}>
              {t("snippets.review")}
            </Button>
          ) : null}
          {mode === "preview" ? (
            <>
              {canInsert ? (
                <Button className="px-2.5!" disabled={busy} onClick={() => send("insert")}>
                  {t("snippets.insert")}
                </Button>
              ) : null}
              <Button variant="primary" className="px-2.5!" busy={busy} onClick={() => send("send")}>
                {t(reviewed.length === 1 ? "snippets.send" : "snippets.sendSelected")}
              </Button>
            </>
          ) : null}
          {mode === "delete" ? (
            <Button variant="destructive" busy={busy} onClick={remove}>
              {t("snippets.delete")}
            </Button>
          ) : null}
          {mode === "results" ? (
            <Button
              variant="primary"
              disabled={busy}
              onClick={() => {
                returningToTerminal.current = true;
                onClose();
              }}
            >
              {t("snippets.return")}
            </Button>
          ) : null}
        </>
      }
    >
      {source ? (
        <label className="mb-4 flex flex-col gap-1.5 text-sm font-medium">
          {t("snippets.source")}
          <Select
            label={t("snippets.source")}
            size="field"
            value={librarySource}
            disabled={busy}
            onValueChange={(next) => {
              library();
              setQuery("");
              listRevision.current++;
              teamFence.current = null;
              setTeamLibrary(null);
              setItems([]);
              setRefreshFailed(false);
              setLoading(true);
              setLibrarySource(next);
            }}
            options={[
              { value: "personal", label: t("snippets.source.personal") },
              { value: "team", label: t("snippets.source.team", { team: source.organizationId }) },
            ]}
          />
        </label>
      ) : null}
      {teamSelected ? (
        <p className="mb-4 text-sm wrap-anywhere text-muted-foreground">{t("snippets.team.readOnly")}</p>
      ) : null}
      {loading ? (
        <p role="status" className="text-sm text-muted-foreground">
          {t("snippets.loading")}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="mb-4 text-sm wrap-anywhere text-attention">
          {error}
        </p>
      ) : null}
      {targetIssue ? (
        <p role="alert" className="mb-4 text-sm text-attention">
          {t(`snippets.targets.${targetIssue}`)}
        </p>
      ) : null}
      {mode === "library" ? (
        <>
          {teamSelected && refreshFailed ? (
            <p role="alert" className="mt-3 text-sm text-attention">
              {t("snippets.team.failed")}
            </p>
          ) : null}
          {teamSelected && !loading && !teamLibrary?.fence ? (
            <p role="status" className="mt-3 text-sm text-muted-foreground">
              {t(
                teamLibrary?.phase === "ready"
                  ? "snippets.team.acknowledgement"
                  : teamLibrary?.phase === "updating"
                    ? "snippets.team.updating"
                    : teamLibrary?.phase === "unavailable"
                      ? "snippets.team.unavailable"
                      : teamLibrary?.phase === "stale"
                        ? "snippets.team.withdrawn"
                        : teamLibrary?.phase === "failed"
                          ? "snippets.team.failed"
                          : "snippets.team.notLoaded",
              )}
            </p>
          ) : null}
          {!loading && !items.length ? (
            !teamSelected || teamLibrary?.fence ? (
              <p className="text-sm text-muted-foreground">
                {t(teamSelected ? "snippets.team.empty" : "snippets.empty")}
              </p>
            ) : null
          ) : null}
          {items.length > 0 ? (
            <div
              onKeyDown={(event) => {
                if (
                  event.key === "Enter" &&
                  !event.nativeEvent.isComposing &&
                  event.target instanceof HTMLInputElement &&
                  !busy &&
                  !loading &&
                  terms.length &&
                  matches.length === 1
                ) {
                  event.preventDefault();
                  choose(matches[0]!);
                }
              }}
            >
              <SearchField
                label={t("snippets.search")}
                placeholder={t("snippets.searchHint")}
                clearLabel={t("hosts.search.clear")}
                value={query}
                onChange={setQuery}
              />
              {!matches.length ? (
                <p role="status" className="mt-4 text-sm text-muted-foreground">
                  {t("snippets.noMatch")}
                </p>
              ) : null}
            </div>
          ) : null}
          <ul aria-label={t("snippets.list")} className="m-0 list-none divide-y divide-border p-0">
            {matches.map((snippet) => (
              <li key={snippet.id} className="flex flex-wrap items-center gap-2 py-3">
                <div className="min-w-0 flex-[1_1_10rem]">
                  <p className="m-0 text-sm font-medium wrap-anywhere">{snippet.name}</p>
                  {snippet.folder ? (
                    <p className="mt-1 text-xs wrap-anywhere text-muted-foreground">
                      {t("snippets.folderValue", { folder: snippet.folder })}
                    </p>
                  ) : null}
                  {snippet.tags.length ? (
                    <p className="mt-1 text-xs wrap-anywhere text-muted-foreground">
                      {t("snippets.tagsValue", { tags: snippet.tags.join(", ") })}
                    </p>
                  ) : null}
                  {snippet.readOnly ? (
                    <p className="mt-2 text-sm text-muted-foreground">{t("snippets.readOnly")}</p>
                  ) : null}
                  {snippet.issue ? (
                    <p className="mt-2 text-sm wrap-anywhere text-attention">{issueText(snippet.issue)}</p>
                  ) : null}
                </div>
                <div className="ml-auto flex flex-wrap items-center gap-1">
                  <Button className="px-2.5!" disabled={busy} onClick={() => choose(snippet)}>
                    {t(snippet.readOnly || snippet.issue ? "snippets.inspect" : "snippets.use")}
                  </Button>
                  {!teamSelected && !snippet.readOnly ? (
                    <>
                      <IconButton label={t("snippets.edit")} disabled={busy} onClick={() => edit(snippet)}>
                        <Pencil aria-hidden="true" className="size-4" />
                      </IconButton>
                      <IconButton
                        label={t("snippets.delete")}
                        disabled={busy}
                        onClick={() => {
                          setSelected(snippet);
                          setIssue(null);
                          setMode("delete");
                        }}
                      >
                        <Trash2 aria-hidden="true" className="size-4" />
                      </IconButton>
                    </>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {mode === "edit" && draft ? (
        <form
          id={formId}
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            save();
          }}
        >
          <Field
            label={t("snippets.name")}
            value={draft.name}
            disabled={busy}
            required
            onChange={(event) => setDraft({ ...draft, name: event.target.value })}
          />
          <Field
            label={t("snippets.template")}
            hint={t("snippets.templateHint")}
            className="font-mono"
            value={draft.template}
            disabled={busy}
            required
            onChange={(event) => setDraft({ ...draft, template: event.target.value })}
          />
          <p className="m-0 text-sm text-muted-foreground">{t("snippets.literal")}</p>
          <Field
            label={t("snippets.folder")}
            value={draft.folder ?? ""}
            disabled={busy}
            onChange={(event) => setDraft({ ...draft, folder: event.target.value || null })}
          />
          <TextAreaField
            label={t("snippets.tags")}
            hint={t("snippets.lines")}
            value={draft.tags.join("\n")}
            disabled={busy}
            onChange={(event) => setDraft({ ...draft, tags: event.target.value ? event.target.value.split("\n") : [] })}
          />
          <h2 className="m-0 text-sm font-medium">{t("snippets.variables")}</h2>
          {variables.map((variable, index) => (
            <fieldset
              key={variable.key}
              disabled={busy}
              className="min-w-0 border-0 border-t border-solid border-border p-0 pt-4"
            >
              <legend className="px-1 text-sm">{t("snippets.variableNumber", { number: index + 1 })}</legend>
              <div className="flex flex-col gap-3">
                <Field
                  label={t("snippets.variableName")}
                  value={variable.name}
                  required
                  onChange={(event) => updateVariable(variable.key, { name: event.target.value })}
                />
                <label className="flex flex-col gap-1.5 text-sm font-medium">
                  {t("snippets.variableKind")}
                  <Select
                    label={t("snippets.variableKind")}
                    size="field"
                    value={variable.kind}
                    onValueChange={(next) =>
                      updateVariable(variable.key, {
                        kind: next,
                        default: null,
                        choices: next === "choice" ? [""] : [],
                      })
                    }
                    options={[
                      { value: "text", label: t("snippets.kind.text") },
                      { value: "integer", label: t("snippets.kind.integer") },
                      { value: "choice", label: t("snippets.kind.choice") },
                    ]}
                  />
                </label>
                {variable.kind === "choice" ? (
                  <TextAreaField
                    label={t("snippets.choices")}
                    hint={t("snippets.choicesHint")}
                    value={variable.choices.join("\n")}
                    onChange={(event) => updateVariable(variable.key, { choices: event.target.value.split("\n") })}
                  />
                ) : null}
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={variable.default !== null}
                    onChange={(event) => updateVariable(variable.key, { default: event.target.checked ? "" : null })}
                  />
                  {t("snippets.hasDefault")}
                </label>
                {variable.default !== null ? (
                  <Field
                    label={t("snippets.default")}
                    value={variable.default}
                    onChange={(event) => updateVariable(variable.key, { default: event.target.value })}
                  />
                ) : null}
                <Button
                  variant="ghost"
                  className="self-start"
                  onClick={() => setVariables((current) => current.filter((item) => item.key !== variable.key))}
                >
                  {t("snippets.removeVariable")}
                </Button>
              </div>
            </fieldset>
          ))}
          <Button
            className="self-start"
            disabled={busy}
            onClick={() =>
              setVariables((current) => [
                ...current,
                { key: crypto.randomUUID(), name: "", kind: "text", default: null, choices: [] },
              ])
            }
          >
            {t("snippets.addVariable")}
          </Button>
        </form>
      ) : null}
      {mode === "values" && selected ? (
        <form
          id={formId}
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            prepare();
          }}
        >
          <h2 className="m-0 text-sm font-medium wrap-anywhere">{selected.name}</h2>
          <pre className="m-0 max-h-52 overflow-auto rounded-md bg-inset p-3 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
            {selected.template}
          </pre>
          <p className="m-0 text-sm text-muted-foreground">
            {t(selected.readOnly ? "snippets.readOnly" : "snippets.literal")}
          </p>
          {selected.issue ? (
            <p className="m-0 text-sm wrap-anywhere text-attention">{issueText(selected.issue)}</p>
          ) : null}
          {!selected.readOnly && !selected.issue ? (
            <fieldset disabled={busy} className="min-w-0 border-0 border-t border-border p-0 pt-4">
              <legend className="px-1 text-sm font-medium">{t("snippets.targets")}</legend>
              {targets.length > 1 ? (
                <p className="mt-1 text-sm text-muted-foreground">{t("snippets.targetsHint")}</p>
              ) : null}
              <div className="flex max-h-52 flex-col gap-3 overflow-auto">
                {targets.map((candidate, index) => {
                  const key = targetKey(candidate);
                  const checked = chosen.includes(key);
                  return (
                    <label key={`${key}/${index}`} className="flex items-start gap-2 text-sm">
                      <Checkbox
                        checked={checked}
                        disabled={!checked && !candidate.canSend()}
                        onChange={(event) => {
                          setTargetIssue(null);
                          if (event.target.checked && chosen.length >= 64) {
                            setTargetIssue("limit");
                            return;
                          }
                          setChosen(event.target.checked ? [...chosen, key] : chosen.filter((value) => value !== key));
                        }}
                      />
                      <span className="min-w-0 wrap-anywhere">
                        {candidate.target}
                        <span className="block text-xs text-muted-foreground">{location(candidate)}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          ) : null}
          {selected.variables.map((variable, index) =>
            selected.readOnly || selected.issue ? (
              <p key={index} className="m-0 text-sm wrap-anywhere">
                {variable.name} · {t(`snippets.kind.${variable.kind}`)}
                {variable.hasDefault ? ` · ${t("snippets.defaultPresent")}` : ""}
              </p>
            ) : variable.kind === "choice" ? (
              <label key={index} className="flex flex-col gap-1.5 text-sm font-medium">
                {variable.name}
                <Select
                  label={variable.name}
                  size="field"
                  disabled={busy}
                  required
                  value={
                    valueOf(variable.name) === undefined
                      ? ""
                      : String(variable.choices.indexOf(valueOf(variable.name) ?? ""))
                  }
                  onValueChange={(next) => {
                    const value = variable.choices[Number(next)];
                    if (value !== undefined) setValues({ ...values, [variable.name]: value });
                  }}
                  options={[
                    { value: "", label: t("snippets.choose"), disabled: true },
                    ...variable.choices.map((choice, choiceIndex) => ({
                      value: String(choiceIndex),
                      label: choice || t("snippets.emptyChoice"),
                    })),
                  ]}
                />
              </label>
            ) : (
              <Field
                key={index}
                label={variable.name}
                hint={variable.kind === "integer" ? t("snippets.integerHint") : undefined}
                value={valueOf(variable.name) ?? ""}
                disabled={busy}
                inputMode={variable.kind === "integer" ? "numeric" : undefined}
                onChange={(event) => setValues({ ...values, [variable.name]: event.target.value })}
              />
            ),
          )}
        </form>
      ) : null}
      {mode === "preview" && prepared ? (
        <div className="flex flex-col gap-4">
          {!canInsert ? <p className="m-0 text-sm text-muted-foreground">{t("snippets.promptWarning")}</p> : null}
          <div className="flex items-start gap-1 rounded-md bg-inset p-1">
            <pre
              aria-label={t("snippets.command")}
              className="m-0 max-h-64 min-w-0 flex-1 overflow-auto p-2 font-mono text-xs whitespace-pre-wrap wrap-anywhere select-text"
            >
              {prepared.command}
            </pre>
            <IconButton
              label={t("snippets.changeReview")}
              disabled={busy}
              onClick={() => {
                setPrepared(null);
                setTeamPrepared(null);
                setReviewed([]);
                setMode("values");
              }}
            >
              <Pencil aria-hidden="true" className="size-4" />
            </IconButton>
          </div>
          <p className="m-0 text-sm text-muted-foreground">
            {t(canInsert ? "snippets.insertHint" : "snippets.enterWarning")}
          </p>
          <ol aria-label={t("snippets.confirmedTargets")} className="m-0 list-decimal space-y-2 pl-5 text-sm">
            {reviewed.map((candidate) => (
              <li key={targetKey(candidate)} className="wrap-anywhere">
                {candidate.target}
                <span className="block text-xs text-muted-foreground">{location(candidate)}</span>
              </li>
            ))}
          </ol>
        </div>
      ) : null}
      {mode === "delete" ? (
        <p className="text-sm wrap-anywhere">{t("snippets.deleteBody", { name: selected?.name ?? "" })}</p>
      ) : null}
      {mode === "results" ? (
        <>
          <p className="text-sm text-muted-foreground">{t("snippets.resultsHint")}</p>
          <ol aria-label={t("snippets.results")} className="m-0 list-decimal space-y-4 pl-5 text-sm">
            {reviewed.map((candidate, index) => (
              <li key={targetKey(candidate)} className="wrap-anywhere">
                <span className="font-medium">{candidate.target}</span>
                <span className="block text-xs text-muted-foreground">{location(candidate)}</span>
                <p role={outcomes[index] === "unknown" ? "alert" : "status"} className="my-1">
                  {t(
                    outcomes[index] === "sent"
                      ? "snippets.sent"
                      : outcomes[index] === "notSent"
                        ? "snippets.notSent"
                        : outcomes[index] === "unknown"
                          ? "snippets.sendFailed"
                          : "snippets.sending",
                  )}
                </p>
              </li>
            ))}
          </ol>
        </>
      ) : null}
    </Dialog>
  );
}
