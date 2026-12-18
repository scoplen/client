// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field, HostEgg, IconButton, Select, Tag, TextAreaField } from "@scoplen/ui";
import { Check, Copy, Pencil, Plus, Trash2, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useI18n } from "../i18n";
import {
  useInventory,
  type CredentialLabel,
  type EditHostError,
  type GroupError,
  type GroupInput,
  type GroupSummary,
  type HostDetails,
  type HostLoginCredential,
  type Id,
  type LoginSummary,
} from "./api";
import { credentialText, routeText } from "./labels";
import { useLoad } from "./use-load";

/** Everything about one host, beside the list. */
export function HostDetailsPanel({
  id,
  groups,
  matchingLogins,
  onClose,
  onDelete,
  onConnect,
}: {
  id: Id;
  groups: GroupSummary[];
  matchingLogins?: Id[];
  onClose: () => void;
  onDelete: (host: HostDetails) => void;
  onConnect?: (profileId: Id, label: string) => void;
}) {
  const { t } = useI18n();
  const api = useInventory();
  const details = useLoad(() => api.host(id), id);
  const [editing, setEditing] = useState(false);
  const editButton = useRef<HTMLButtonElement>(null);
  const wasEditing = useRef(false);
  useEffect(() => {
    if (wasEditing.current && !editing) editButton.current?.focus();
    wasEditing.current = editing;
  }, [editing]);

  return (
    <aside
      aria-labelledby="host-details-title"
      className="scoplen-slide-in flex w-[22rem] shrink-0 flex-col border-l-(length:--scoplen-border-width) border-border bg-raised max-lg:absolute max-lg:inset-y-0 max-lg:right-0 max-lg:z-20 max-lg:shadow-(--scoplen-shadow-overlay)"
    >
      <div className="flex items-start gap-3 border-b border-border/70 bg-inset/20 px-5 pt-5 pb-5">
        {details.state === "ready" && details.data ? (
          <HostEgg
            key={details.data.id}
            seed={details.data.id}
            active
            size="2.75rem"
            className="scoplen-hop-in -mt-1"
          />
        ) : null}
        <div className={`min-w-0 flex-1 ${details.state === "ready" ? "scoplen-reveal" : ""}`}>
          {details.state === "ready" && details.data ? (
            <>
              <h2 id="host-details-title" className="ui-display m-0 text-xl break-words">
                {details.data.name}
              </h2>
              <p className="mt-0.5 mb-0 font-mono text-xs break-all text-muted-foreground select-text">
                {details.data.address}
                {details.data.port !== 22 ? `:${details.data.port}` : ""}
              </p>
            </>
          ) : (
            <h2 id="host-details-title" className="sr-only">
              {t("hosts.loading")}
            </h2>
          )}
        </div>
        <IconButton label={t("host.close")} onClick={onClose} className="-mr-2">
          <X aria-hidden="true" className="size-4" />
        </IconButton>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-5 py-6">
        {details.state === "failed" ? (
          <p role="alert" className="text-sm text-attention">
            {t("failed.body")} {t("startup.error.reference", { reference: details.reference })}
          </p>
        ) : null}
        {details.state === "ready" && details.data === null ? (
          <p className="text-sm text-muted-foreground">{t("host.missing")}</p>
        ) : null}
        {details.state === "ready" && details.data ? (
          <Body host={details.data} groups={groups} matchingLogins={matchingLogins} onConnect={onConnect} />
        ) : null}
      </div>

      {details.state === "ready" && details.data ? (
        <div className="scoplen-reveal flex items-center justify-end gap-2 border-t-(length:--scoplen-border-width) border-border px-3 py-2">
          <IconButton ref={editButton} label={t("host.edit")} onClick={() => setEditing(true)}>
            <Pencil aria-hidden="true" className="size-4" />
          </IconButton>
          <IconButton
            label={t("host.delete")}
            className="hover:bg-attention/10! hover:text-attention! focus-visible:text-attention"
            onClick={() => onDelete(details.data!)}
          >
            <Trash2 aria-hidden="true" className="size-4" />
          </IconButton>
        </div>
      ) : null}
      {details.state === "ready" && details.data ? (
        <EditHostDialog
          key={`${details.data.id}:${editing ? "open" : "closed"}`}
          open={editing}
          onOpenChange={setEditing}
          host={details.data}
          groups={groups}
        />
      ) : null}
    </aside>
  );
}

function EditHostDialog({
  open,
  onOpenChange,
  host,
  groups,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  host: HostDetails;
  groups: GroupSummary[];
}) {
  const { t } = useI18n();
  const api = useInventory();
  const [name, setName] = useState(host.name);
  const [address, setAddress] = useState(host.address);
  const [port, setPort] = useState(String(host.port));
  const [notes, setNotes] = useState(host.notes ?? "");
  const [tags, setTags] = useState(formatTags(host.tags));
  const [selectedGroups, setSelectedGroups] = useState<string[]>(host.groups);
  const credentials = useLoad(async () => {
    const result = await api.credentials();
    if (result.status === "ok") return result;
    const reference = result.error.kind === "failed" ? result.error.reference : result.error.kind;
    return { status: "error", error: { kind: "failed", reference } };
  }, "host-edit-credentials");
  const [loginCredentials, setLoginCredentials] = useState<Record<Id, HostLoginCredential>>({});
  const [availableGroups, setAvailableGroups] = useState(groups);
  const [groupDialog, setGroupDialog] = useState<{ id?: string } | null>(null);
  const [problem, setProblem] = useState<EditProblem | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const portNumber = Number(port);
    if (!name.trim()) return setProblem({ field: "name", message: t("host.edit.error.emptyName") });
    if (!address.trim() || /\s/.test(address)) {
      return setProblem({ field: "address", message: t("host.edit.error.invalidAddress") });
    }
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535) {
      return setProblem({ field: "port", message: t("host.edit.error.invalidPort") });
    }
    const parsed = parseTags(tags);
    if (parsed.error) return setProblem({ field: "tags", message: t("host.edit.error.invalidTag") });
    setProblem(null);
    setBusy(true);
    const outcome = await api.updateHost(host.id, {
      name: name.trim(),
      address: address.trim(),
      port: portNumber,
      notes: notes.trim() || null,
      tags: parsed.tags,
      groups: selectedGroups,
      loginCredentials,
    });
    setBusy(false);
    if (outcome.status === "ok") {
      onOpenChange(false);
    } else {
      setProblem(errorForEdit(t, outcome.error));
    }
  };

  const onGroupSaved = (group: GroupSummary, created: boolean) => {
    setAvailableGroups((current) => {
      const without = current.filter((item) => item.id !== group.id);
      return [...without, group];
    });
    if (created) setSelectedGroups((current) => (current.includes(group.id) ? current : [...current, group.id]));
    setGroupDialog(null);
  };

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title={t("host.edit.title")}
        closeLabel={t("host.close")}
        footer={
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
              {t("host.edit.cancel")}
            </Button>
            <Button variant="primary" type="submit" form="edit-host" busy={busy}>
              {t("host.edit.save")}
            </Button>
          </>
        }
      >
        <form id="edit-host" onSubmit={(event) => void submit(event)} noValidate className="flex flex-col gap-4">
          <Field
            label={t("host.edit.name")}
            value={name}
            onChange={(event) => setName(event.target.value)}
            error={problem?.field === "name" ? problem.message : undefined}
            autoFocus
          />
          <Field
            label={t("host.edit.address")}
            value={address}
            onChange={(event) => setAddress(event.target.value)}
            error={problem?.field === "address" ? problem.message : undefined}
            className="[&_input]:font-mono"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
          />
          <Field
            label={t("host.edit.port")}
            value={port}
            onChange={(event) => setPort(event.target.value)}
            error={problem?.field === "port" ? problem.message : undefined}
            inputMode="numeric"
            className="[&_input]:font-mono"
          />
          {host.logins.length > 0 && credentials.state !== "ready" ? (
            <p role={credentials.state === "failed" ? "alert" : "status"} className="m-0 text-sm text-muted-foreground">
              {t(credentials.state === "failed" ? "host.edit.credentialFailed" : "host.edit.credentialLoading")}
            </p>
          ) : null}
          {host.logins.map((login) => {
            const choice = loginCredentials[login.id];
            const selected = choice
              ? choice.kind === "keyboardInteractive"
                ? "interactive"
                : (choice.credential ?? "")
              : login.credential?.kind === "keyboardInteractive"
                ? "interactive"
                : (login.credential?.id ?? "");
            const saved =
              credentials.state === "ready"
                ? credentials.data.filter((credential) => credential.kind !== "keyboardInteractive")
                : [];
            return (
              <div key={login.id} className="flex min-w-0 flex-col gap-1.5 text-sm">
                <label htmlFor={`host-login-${login.id}`} className="font-medium wrap-anywhere">
                  {t("host.edit.loginCredential", { name: login.name ?? login.username })}
                </label>
                <Select
                  id={`host-login-${login.id}`}
                  label={t("host.edit.loginCredential", { name: login.name ?? login.username })}
                  size="field"
                  aria-describedby={selected === "interactive" ? `host-login-hint-${login.id}` : undefined}
                  value={selected}
                  onValueChange={(value) => {
                    setLoginCredentials((current) => ({
                      ...current,
                      [login.id]:
                        value === "interactive"
                          ? { kind: "keyboardInteractive" }
                          : { kind: "saved", credential: value || null },
                    }));
                  }}
                  className="max-w-full font-normal"
                  options={[
                    { value: "", label: t("objects.profile.anyCredential") },
                    { value: "interactive", label: t("objects.credential.kind.keyboardInteractive") },
                    ...(login.credential &&
                    login.credential.kind !== "keyboardInteractive" &&
                    !saved.some((credential) => credential.id === login.credential!.id)
                      ? [{ value: login.credential.id, label: credentialText(t, login.credential) }]
                      : []),
                    ...saved.map((credential) => ({
                      value: credential.id,
                      label: credentialText(t, { ...credential, fingerprint: null, comment: null }),
                    })),
                  ]}
                />
                {selected === "interactive" ? (
                  <span id={`host-login-hint-${login.id}`} className="text-muted-foreground">
                    {t("add.interactive.hint")}
                  </span>
                ) : null}
              </div>
            );
          })}
          <TextAreaField
            label={t("host.edit.notes")}
            value={notes}
            onChange={(event) => setNotes(event.target.value)}
            error={problem?.field === "notes" ? problem.message : undefined}
          />
          <TextAreaField
            label={t("host.edit.tags")}
            hint={t("host.edit.tagsHint")}
            value={tags}
            onChange={(event) => setTags(event.target.value)}
            error={problem?.field === "tags" ? problem.message : undefined}
          />
          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
            <legend className="text-sm font-medium">{t("host.edit.groups")}</legend>
            {availableGroups.map((group) => (
              <div key={group.id} className="flex items-center gap-2 text-sm">
                <label htmlFor={`host-group-${group.id}`} className="flex min-w-0 flex-1 items-center gap-2">
                  <input
                    id={`host-group-${group.id}`}
                    type="checkbox"
                    checked={selectedGroups.includes(group.id)}
                    onChange={(event) =>
                      setSelectedGroups((current) =>
                        event.target.checked ? [...current, group.id] : current.filter((id) => id !== group.id),
                      )
                    }
                    className="size-4 accent-[var(--primary)]"
                  />
                  <span className="min-w-0 truncate">{group.name}</span>
                </label>
                <button
                  type="button"
                  aria-label={t("host.edit.groupEditButton", { name: group.name })}
                  className="shrink-0 text-xs text-primary hover:underline"
                  onClick={() => setGroupDialog({ id: group.id })}
                >
                  {t("host.edit.groupEdit")}
                </button>
              </div>
            ))}
            <Button type="button" variant="ghost" className="-ml-3 w-fit gap-1.5" onClick={() => setGroupDialog({})}>
              <Plus aria-hidden="true" className="size-4" />
              {t("host.edit.groupCreate")}
            </Button>
          </fieldset>
          {problem?.field === "form" ? (
            <p role="alert" className="m-0 text-sm text-attention">
              {problem.message}
            </p>
          ) : null}
        </form>
      </Dialog>
      {groupDialog ? (
        <GroupDialog
          key={groupDialog.id ?? "new"}
          open
          group={availableGroups.find((group) => group.id === groupDialog.id)}
          groups={availableGroups}
          onOpenChange={(next) => !next && setGroupDialog(null)}
          onSaved={onGroupSaved}
        />
      ) : null}
    </>
  );
}

type EditProblem = { field: "name" | "address" | "port" | "notes" | "tags" | "groups" | "form"; message: string };

function errorForEdit(t: ReturnType<typeof useI18n>["t"], error: EditHostError): EditProblem {
  switch (error.kind) {
    case "emptyName":
      return { field: "name", message: t("host.edit.error.emptyName") };
    case "invalidAddress":
      return { field: "address", message: t("host.edit.error.invalidAddress") };
    case "invalidPort":
      return { field: "port", message: t("host.edit.error.invalidPort") };
    case "notesTooLong":
      return { field: "notes", message: t("host.edit.error.notesTooLong") };
    case "invalidTag":
      return { field: "tags", message: t("host.edit.error.invalidTag") };
    case "groupNotFound":
      return { field: "groups", message: t("host.edit.error.groupNotFound") };
    case "invalidLogin":
    case "invalidCredential":
      return { field: "form", message: t("host.edit.error.invalidLoginCredential") };
    case "failed":
      return {
        field: "form",
        message: `${t("failed.body")} ${t("startup.error.reference", { reference: error.reference })}`,
      };
  }
}

function formatTags(tags: Record<string, string>): string {
  return Object.entries(tags)
    .map(([key, value]) => (value ? `${key}=${value}` : key))
    .join("\n");
}

function parseTags(value: string): { tags: Record<string, string>; error?: true } {
  const tags: Record<string, string> = {};
  for (const line of value.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const separator = trimmed.indexOf("=");
    const key = (separator < 0 ? trimmed : trimmed.slice(0, separator)).trim();
    const tagValue = separator < 0 ? "" : trimmed.slice(separator + 1).trim();
    if (!key || key in tags) return { tags, error: true };
    tags[key] = tagValue;
  }
  return { tags };
}

function GroupDialog({
  open,
  group,
  groups,
  onOpenChange,
  onSaved,
}: {
  open: boolean;
  group?: GroupSummary;
  groups: GroupSummary[];
  onOpenChange: (open: boolean) => void;
  onSaved: (group: GroupSummary, created: boolean) => void;
}) {
  const { t } = useI18n();
  const api = useInventory();
  const [name, setName] = useState(group?.name ?? "");
  const [parent, setParent] = useState(group?.parent ?? "");
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!name.trim()) return setProblem(t("host.edit.groupError.emptyName"));
    setBusy(true);
    const input: GroupInput = { name: name.trim(), parent: parent || null };
    const outcome = group ? await api.updateGroup(group.id, input) : await api.createGroup(input);
    setBusy(false);
    if (outcome.status === "ok") onSaved(outcome.data, !group);
    else setProblem(groupErrorText(t, outcome.error));
  };
  const parentOptions = groups.filter((candidate) => candidate.id !== group?.id);
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={group ? t("host.edit.groupEditTitle") : t("host.edit.groupCreateTitle")}
      closeLabel={t("host.close")}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            {t("host.edit.cancel")}
          </Button>
          <Button variant="primary" type="submit" form="edit-group" busy={busy}>
            {t("host.edit.save")}
          </Button>
        </>
      }
    >
      <form id="edit-group" onSubmit={(event) => void submit(event)} noValidate className="flex flex-col gap-4">
        <Field
          label={t("host.edit.groupName")}
          value={name}
          onChange={(event) => setName(event.target.value)}
          error={problem}
          autoFocus
        />
        <label className="flex flex-col gap-1.5 text-sm font-medium" htmlFor="group-parent">
          {t("host.edit.groupParent")}
          <Select
            id="group-parent"
            label={t("host.edit.groupParent")}
            size="field"
            value={parent}
            onValueChange={setParent}
            className="font-normal"
            options={[
              { value: "", label: t("host.edit.groupNoParent") },
              ...parentOptions.map((candidate) => ({ value: candidate.id, label: candidate.name })),
            ]}
          />
        </label>
      </form>
    </Dialog>
  );
}

function groupErrorText(t: ReturnType<typeof useI18n>["t"], error: GroupError): string {
  switch (error.kind) {
    case "emptyName":
      return t("host.edit.groupError.emptyName");
    case "parentNotFound":
      return t("host.edit.groupError.parentNotFound");
    case "selfParent":
      return t("host.edit.groupError.selfParent");
    case "failed":
      return `${t("failed.body")} ${t("startup.error.reference", { reference: error.reference })}`;
  }
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-6 last:mb-0">
      <h3 className="mt-0 mb-2 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted-foreground uppercase">
        {title}
      </h3>
      {children}
    </section>
  );
}

function Body({
  host,
  groups,
  matchingLogins,
  onConnect,
}: {
  host: HostDetails;
  groups: GroupSummary[];
  matchingLogins?: Id[];
  onConnect?: (profileId: Id, label: string) => void;
}) {
  const { t } = useI18n();
  const tags = Object.entries(host.tags);
  const memberOf = groups.filter((g) => host.groups.includes(g.id));
  const logins = matchingLogins ? host.logins.filter((login) => matchingLogins.includes(login.id)) : host.logins;

  return (
    <div className="scoplen-reveal">
      {logins.length === 1 ? (
        <div className="mb-6 last:mb-0">
          <LoginLine login={logins[0]!} hostName={host.name} onConnect={onConnect} />
        </div>
      ) : logins.length > 1 ? (
        <Section title={t("host.logins")}>
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {logins.map((login) => (
              <li key={login.id}>
                <LoginLine login={login} hostName={host.name} onConnect={onConnect} />
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      {tags.length > 0 ? (
        <Section title={t("host.tags")}>
          <div className="flex flex-wrap gap-1.5">
            {tags.map(([key, value]) => (
              <Tag key={key}>{value ? `${key}: ${value}` : key}</Tag>
            ))}
          </div>
        </Section>
      ) : null}

      {memberOf.length > 0 ? (
        <Section title={t("host.groups")}>
          <p className="m-0 text-sm">{memberOf.map((g) => g.name).join(", ")}</p>
        </Section>
      ) : null}

      {host.notes ? (
        <Section title={t("host.notes")}>
          <p className="m-0 text-sm whitespace-pre-wrap">{host.notes}</p>
        </Section>
      ) : null}
    </div>
  );
}

function LoginLine({
  login,
  hostName,
  onConnect,
}: {
  login: LoginSummary;
  hostName: string;
  onConnect?: (profileId: Id, label: string) => void;
}) {
  const { t } = useI18n();
  const label = `${hostName} · ${login.name ?? login.username}`;
  return (
    <div className="flex flex-col gap-0.5 rounded-lg border-(length:--scoplen-border-width) border-border-strong/80 bg-background/75 px-3.5 py-3 transition-colors duration-(--duration-state) hover:border-primary/60">
      <div className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-2">
          <span className="truncate font-mono text-sm">{login.name ?? login.username}</span>
          {login.isDefault && login.name ? (
            <span className="shrink-0 text-xs text-muted-foreground">{t("host.default")}</span>
          ) : null}
        </span>
        {onConnect ? (
          <Button variant="primary" className="h-8 shrink-0 px-3.5 text-xs" onClick={() => onConnect(login.id, label)}>
            {t("session.connect")}
          </Button>
        ) : null}
      </div>
      <span className="text-xs text-muted-foreground">
        {credentialText(t, login.credential)} · {routeText(t, login.route)}
      </span>
      {login.credential?.publicKey ? <CopyPublicKey credential={login.credential} /> : null}
    </div>
  );
}

/**
 * The public half of a key, for adding to a host's `authorized_keys`.
 * Copying is the whole task, so the key itself is not shown.
 */
function CopyPublicKey({ credential }: { credential: CredentialLabel }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const copy = async () => {
    setCopyFailed(false);
    try {
      await navigator.clipboard.writeText(credential.publicKey ?? "");
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
      setCopyFailed(true);
    }
  };
  return (
    <>
      <button
        type="button"
        title={t("host.publicKey.hint")}
        onClick={() => void copy()}
        className="mt-1 inline-flex items-center gap-1.5 self-start rounded text-xs text-primary hover:underline"
      >
        {copied ? <Check aria-hidden="true" className="size-3.5" /> : <Copy aria-hidden="true" className="size-3.5" />}
        <span aria-live="polite">{copied ? t("host.publicKey.copied") : t("host.publicKey.copy")}</span>
      </button>
      {copyFailed ? (
        <p role="alert" className="m-0 text-xs text-attention">
          {t("host.publicKey.copyFailed")}
        </p>
      ) : null}
    </>
  );
}
