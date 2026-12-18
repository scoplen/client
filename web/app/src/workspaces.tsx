// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field, IconButton, Mark, Select } from "@scoplen/ui";
import { PanelsTopLeft, Search, Trash2 } from "lucide-react";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";
import type {
  OpenedWorkspace,
  WorkspaceInput,
  WorkspaceIssue,
  WorkspaceView,
  WorkspaceTree,
  WorkspaceTreeInput,
  AccessProfileSummary,
  ForwardSummary,
} from "./ipc/bindings";
import { useStoreChanges } from "./ipc/store-events";

/** The shell supplies current visible intent; Rust validates and saves the complete set. */
export function WorkspacesDialog({
  tabs,
  active,
  onOpen,
  onFind,
  onClose,
  teamSessions = false,
}: {
  tabs: WorkspaceInput["tabs"];
  active: number | null;
  onOpen: (workspace: OpenedWorkspace) => void;
  onFind: () => void;
  onClose: () => void;
  teamSessions?: boolean;
}) {
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [items, setItems] = useState<WorkspaceView[]>([]);
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState<"save" | "open" | "delete" | "refresh" | null>(null);
  const busy = pending !== null;
  const [listIssue, setListIssue] = useState<WorkspaceIssue | null>(null);
  const [issue, setIssue] = useState<WorkspaceIssue | null>(null);
  const [name, setName] = useState("");
  const [deleting, setDeleting] = useState<WorkspaceView | null>(null);
  const [reviewing, setReviewing] = useState<{ item: WorkspaceView; details: OpenedWorkspace } | null>(null);
  const [choices, setChoices] = useState<{ forwards: ForwardSummary[]; profiles: AccessProfileSummary[] } | null>(null);
  const [choicesFailed, setChoicesFailed] = useState(false);
  const [selected, setSelected] = useState<WorkspaceInput["forwards"]>([]);
  const alive = useRef(false);
  const openingTerminal = useRef(false);
  const inFlight = useRef(false);
  const revision = useRef(0);
  const formId = useId();
  const containsOutput = (tree: WorkspaceTreeInput): boolean =>
    tree.kind === "savedOutput" ||
    (tree.kind === "split" && (containsOutput(tree.first) || containsOutput(tree.second)));
  const offline = tabs.some((tab) => containsOutput(tab.tree));
  const hasTerminal = tabs.length > 0;
  const hasSessions = hasTerminal || selected.length > 0;
  const hasForwards = !!choices?.forwards.length;
  const showForm = hasSessions || hasForwards || name !== "";
  const missingForwards = selected.filter(
    (entry) => choices && !choices.forwards.some((forward) => forward.id === entry.forwardId),
  );
  const canRefresh =
    listIssue ||
    choicesFailed ||
    missingForwards.length > 0 ||
    (issue && ["invalidId", "notFound", "storage", "missingDependency"].includes(issue.kind));

  const reload = useCallback(() => {
    const request = ++revision.current;
    return Promise.allSettled([
      commands.workspacesList(),
      commands.inventoryForwards(),
      commands.inventoryAccessProfiles(),
    ]).then(([listed, forwards, profiles]) => {
      if (!alive.current || request !== revision.current) return;
      setLoading(false);
      if (listed.status === "rejected") setListIssue({ kind: "storage" });
      else if (listed.value.status === "error") setListIssue(listed.value.error);
      else {
        setItems(listed.value.data);
        setListIssue(null);
      }
      if (
        forwards.status === "fulfilled" &&
        forwards.value.status === "ok" &&
        profiles.status === "fulfilled" &&
        profiles.value.status === "ok"
      ) {
        setChoices({ forwards: forwards.value.data, profiles: profiles.value.data });
        setChoicesFailed(false);
      } else setChoicesFailed(true);
    });
  }, [commands]);
  useEffect(() => {
    alive.current = true;
    void reload();
    return () => {
      alive.current = false;
    };
  }, [reload]);
  useStoreChanges(["workspace", "accessProfile", "host", "credential", "route", "hostGroup", "forward"], () => {
    setReviewing(null);
    void reload();
  });

  const run = async (action: NonNullable<typeof pending>, operation: () => Promise<void>) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(action);
    if (action !== "refresh") setIssue(null);
    try {
      await operation();
    } catch {
      if (alive.current) setIssue({ kind: "storage" });
    } finally {
      inFlight.current = false;
      if (alive.current) setPending(null);
    }
  };
  const save = () => {
    if (teamSessions || !hasSessions || offline) return;
    void run("save", async () => {
      const result = await commands.workspacesCreate({ name, tabs, active, forwards: selected });
      if (!alive.current) return;
      if (result.status === "error") setIssue(result.error);
      else {
        setName("");
        setSelected([]);
        await reload();
      }
    });
  };
  const open = (item: WorkspaceView, review = false) =>
    void run("open", async () => {
      const request = revision.current;
      const result = await commands.workspacesOpen(item.id);
      if (!alive.current) return;
      if (result.status === "error") {
        setIssue(result.error);
        await reload();
      } else if (review) {
        if (request === revision.current) setReviewing({ item, details: result.data });
      } else {
        openingTerminal.current = result.data.active !== null;
        onOpen(result.data);
        onClose();
      }
    });
  const remove = () => {
    if (!deleting) return;
    void run("delete", async () => {
      const result = await commands.workspacesDelete(deleting.id);
      if (!alive.current) return;
      if (result.status === "error") setIssue(result.error);
      else {
        setDeleting(null);
        await reload();
      }
    });
  };
  const list = (unavailable: boolean) => {
    const group = items.filter((item) => Boolean(item.issue) === unavailable);
    if (group.length === 0) return null;
    return (
      <section aria-labelledby={`${formId}-${unavailable ? "unavailable" : "saved"}`}>
        <h2
          id={`${formId}-${unavailable ? "unavailable" : "saved"}`}
          className={unavailable ? "text-sm font-medium" : "sr-only"}
        >
          {t(unavailable ? "workspaces.unavailable" : "workspaces.saved")}
        </h2>
        {!unavailable ? <p className="mb-1 text-muted-foreground">{t("workspaces.description")}</p> : null}
        <ul className="m-0 list-none divide-y divide-border p-0">
          {group.map((item) => (
            <li key={item.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 last:pb-0">
              <div className="min-w-0 flex-1 basis-32">
                <p className="m-0 font-medium wrap-anywhere">{item.name || t("workspaces.unnamed")}</p>
                <p className="mt-1 mb-0 text-xs text-muted-foreground">
                  {item.issue
                    ? t(`workspaces.issue.${item.issue.kind}`)
                    : `${t("workspaces.tabs", { count: item.tabCount })} · ${t("workspaces.forwards", { count: item.forwardCount })}`}
                </p>
              </div>
              <div className="ml-auto flex items-center gap-1">
                {!item.issue ? (
                  <IconButton label={t("workspaces.review")} disabled={busy} onClick={() => open(item, true)}>
                    <PanelsTopLeft aria-hidden="true" className="size-4" />
                  </IconButton>
                ) : null}
                <Button
                  variant="ghost"
                  className="px-2"
                  aria-label={t("workspaces.open")}
                  disabled={busy || !!item.issue}
                  onClick={() => open(item)}
                >
                  {t("palette.open")}
                </Button>
                <IconButton
                  label={t("workspaces.delete")}
                  disabled={busy}
                  onClick={() => {
                    setDeleting(item);
                    setIssue(null);
                  }}
                >
                  <Trash2 aria-hidden="true" className="size-4" />
                </IconButton>
              </div>
            </li>
          ))}
        </ul>
      </section>
    );
  };
  return (
    <Dialog
      open
      finalFocus={() => !openingTerminal.current}
      onOpenChange={(value) => !value && !busy && onClose()}
      title={t("workspaces.title")}
      closeLabel={t("workspaces.close")}
      footer={null}
    >
      <div className="space-y-5 text-sm">
        {deleting ? (
          <div className="space-y-3">
            <p>{t("workspaces.deleteBody", { name: deleting.name || t("workspaces.unnamed") })}</p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="ghost" disabled={busy} onClick={() => setDeleting(null)}>
                {t("workspaces.cancel")}
              </Button>
              <Button variant="destructive" busy={busy} onClick={remove}>
                {t("workspaces.delete")}
              </Button>
            </div>
          </div>
        ) : reviewing ? (
          <section className="space-y-3" aria-labelledby={`${formId}-layout`}>
            <h2 className="m-0 text-base font-medium wrap-anywhere" id={`${formId}-layout`}>
              {reviewing.item.name || t("workspaces.unnamed")}
            </h2>
            <p className="m-0 text-muted-foreground">{t("workspaces.description")}</p>
            {reviewing.details.tabs.map((tab, index) => (
              <div className="border-t border-border pt-2" key={tab.focusedSessionId}>
                <h3 className="m-0 mb-1 text-sm font-medium">
                  {t("workspaces.previewTab", { tab: index + 1 })}
                  {index === reviewing.details.active ? ` · ${t("workspaces.previewSelected")}` : ""}
                </h3>
                <WorkspaceLayout tree={tab.tree} focused={tab.focusedSessionId} />
              </div>
            ))}
            {reviewing.details.forwards.length > 0 ? (
              <div className="border-t border-border pt-2">
                <h3 className="m-0 mb-1 text-sm font-medium">{t("workspaces.restoreTitle")}</h3>
                <ul className="m-0 list-inside p-0">
                  {reviewing.details.forwards.map((forward) => (
                    <li key={forward.forwardId} className="wrap-anywhere">
                      {forward.name} · {forward.label}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="ghost" disabled={busy} onClick={() => setReviewing(null)}>
                {t("workspaces.cancel")}
              </Button>
              <Button variant="primary" busy={busy} onClick={() => open(reviewing.item)}>
                {t("workspaces.open")}
              </Button>
            </div>
          </section>
        ) : (
          <>
            {loading ? (
              <p role="status" className={showForm ? "sr-only" : "text-muted-foreground"}>
                {t("workspaces.loading")}
              </p>
            ) : items.length === 0 && !showForm && !issue && !listIssue && !choicesFailed ? (
              <div className="scoplen-rise flex flex-col items-center pb-3 text-center">
                <Mark size="2.5rem" className="mb-3 text-primary" />
                <p className="font-medium">{t("workspaces.empty")}</p>
                <p className="mt-1 text-muted-foreground">{t("workspaces.emptyHint")}</p>
                <Button variant="primary" className="mt-5 gap-2" onClick={onFind}>
                  <Search aria-hidden="true" className="size-4" />
                  {t("palette.title")}
                </Button>
              </div>
            ) : (
              <>
                {list(false)}
                {list(true)}
              </>
            )}
            {showForm ? (
              <form
                id={formId}
                className={`flex flex-col gap-4 ${items.length ? "border-t border-border pt-4" : ""}`}
                onSubmit={(event) => {
                  event.preventDefault();
                  save();
                }}
              >
                <Field
                  label={t("workspaces.name")}
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  disabled={busy || offline || teamSessions}
                />
                {hasForwards || selected.length > 0 ? (
                  <fieldset disabled={busy || offline || teamSessions} className="m-0 min-w-0 space-y-3 border-0 p-0">
                    <legend className="mb-2 font-medium">{t("workspaces.selectForwards")}</legend>
                    {hasForwards ? <p className="text-muted-foreground">{t("workspaces.forwardHelp")}</p> : null}
                    {choices?.forwards.map((forward) => {
                      const chosen = selected.find((entry) => entry.forwardId === forward.id);
                      return (
                        <div key={forward.id} className="grid items-center gap-x-3 gap-y-1 min-[30rem]:grid-cols-2">
                          <label htmlFor={`${formId}-forward-${forward.id}`} className="wrap-anywhere">
                            {t("workspaces.forwardLogin", { name: forward.name })}
                          </label>
                          <Select
                            id={`${formId}-forward-${forward.id}`}
                            label={t("workspaces.forwardLogin", { name: forward.name })}
                            className="w-full"
                            size="field"
                            value={chosen?.profileId ?? ""}
                            disabled={busy || offline || teamSessions || (!chosen && selected.length >= 16)}
                            options={[
                              { value: "", label: t("workspaces.omitForward") },
                              ...(chosen && !choices.profiles.some((profile) => profile.id === chosen.profileId)
                                ? [{ value: chosen.profileId, label: t("workspaces.missingLogin"), disabled: true }]
                                : []),
                              ...choices.profiles.map((profile) => ({
                                value: profile.id,
                                label: `${profile.hostName ?? profile.host} · ${profile.name ?? profile.username}`,
                              })),
                            ]}
                            onValueChange={(profileId) =>
                              setSelected((current) => {
                                const other = current.filter((entry) => entry.forwardId !== forward.id);
                                return profileId ? [...other, { forwardId: forward.id, profileId }] : other;
                              })
                            }
                          />
                        </div>
                      );
                    })}
                    {missingForwards.map((entry) => (
                      <div key={entry.forwardId} className="flex flex-wrap items-center gap-2">
                        <p role="alert" className="m-0 min-w-0 flex-1 break-all text-attention">
                          {t("workspaces.missingForward", { id: entry.forwardId })}
                        </p>
                        <Button
                          variant="ghost"
                          onClick={() =>
                            setSelected((current) => current.filter((item) => item.forwardId !== entry.forwardId))
                          }
                        >
                          {t("workspaces.omitForward")}
                        </Button>
                      </div>
                    ))}
                    {hasForwards ? (
                      <p className="m-0 text-xs text-muted-foreground">{t("workspaces.forwardLimit")}</p>
                    ) : null}
                  </fieldset>
                ) : null}
                {teamSessions ? (
                  <p role="status">{t("workspaces.teamUnavailable")}</p>
                ) : offline || (!hasSessions && !hasForwards) ? (
                  <p className="text-muted-foreground">
                    {t(offline ? "workspaces.issue.savedOutputUnsupported" : "workspaces.issue.emptyTabs")}
                  </p>
                ) : null}
                <div className="flex flex-wrap items-center justify-end gap-3">
                  {hasTerminal && !offline && !teamSessions ? (
                    <span className="mr-auto text-muted-foreground">
                      {t("workspaces.tabs", { count: tabs.length })}
                    </span>
                  ) : null}
                  <Button
                    type="submit"
                    variant="primary"
                    busy={pending === "save"}
                    disabled={busy || !hasSessions || offline || teamSessions || name.trim() === ""}
                  >
                    {t("workspaces.save")}
                  </Button>
                </div>
              </form>
            ) : null}
            {choicesFailed ? (
              <p role="alert" className="text-attention">
                {t("workspaces.forwardsFailed")}
              </p>
            ) : null}
            {listIssue && listIssue.kind !== issue?.kind ? (
              <p role="alert" className="text-attention">
                {t(listIssue.kind === "storage" ? "workspaces.listFailed" : `workspaces.issue.${listIssue.kind}`)}
              </p>
            ) : null}
          </>
        )}
        {issue ? (
          <p role="alert" className="m-0 text-attention">
            {t(`workspaces.issue.${issue.kind}`)}
          </p>
        ) : null}
        {canRefresh && !deleting && !reviewing ? (
          <Button
            variant="secondary"
            busy={pending === "refresh"}
            disabled={busy}
            onClick={() =>
              void run("refresh", async () => {
                await reload();
                if (alive.current) setIssue(null);
              })
            }
          >
            {t("workspaces.refresh")}
          </Button>
        ) : null}
      </div>
    </Dialog>
  );
}

function WorkspaceLayout({ tree, focused }: { tree: WorkspaceTree; focused: string }) {
  const { t } = useI18n();
  if (tree.kind === "terminal") {
    const { label, files, sessionId } = tree.terminal;
    return (
      <p className="m-0 min-w-0 py-1 text-xs wrap-anywhere">
        {label}
        {sessionId === focused ? ` · ${t("workspaces.previewFocused")}` : ""}
        {files ? (
          <span className="block pt-0.5 text-muted-foreground">
            {t("session.files.title")} · <code>{files.label}</code>
          </span>
        ) : null}
      </p>
    );
  }
  return (
    <div
      className={`grid min-w-0 gap-2 border-l border-border pl-2 ${tree.direction === "horizontal" ? "grid-cols-2" : ""}`}
    >
      <WorkspaceLayout tree={tree.first} focused={focused} />
      <WorkspaceLayout tree={tree.second} focused={focused} />
    </div>
  );
}
