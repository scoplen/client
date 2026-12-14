// SPDX-License-Identifier: Apache-2.0
import {
  HostEgg,
  Mark,
  Segmented,
  resolveScheme,
  themes,
  useAppearance,
  type SchemeChoice,
  type ThemeId,
} from "@scoplen/ui";
import { Check, Database, Palette, RefreshCw, SquareTerminal, UserRound } from "lucide-react";
import { useState } from "react";
import { useI18n } from "./i18n";
import { languageChoices, useLanguage, type LanguageChoice } from "./language";
import type { SessionTarget, Status } from "./ipc/bindings";
import { PassphraseSettings } from "./local-data";
import { PersonalSettings } from "./personal-settings";
import { TerminalSettings } from "./terminal-settings";
import { InventoryTransferSettings } from "./inventory-transfer-settings";
import { TeamInventoryImportSettings } from "./team-inventory-import";
import { UpdateSettings } from "./update-settings";

export type SettingsSection = "appearance" | "terminal" | "data" | "updates" | "personal";
const sections: SettingsSection[] = ["appearance", "terminal", "data", "updates", "personal"];
const sectionIcons = {
  appearance: Palette,
  terminal: SquareTerminal,
  data: Database,
  updates: RefreshCw,
  personal: UserRound,
};

/**
 * Device preferences, updates and account access.
 */
export function SettingsView({
  status,
  onStatus,
  section: initial = "appearance",
  setupRequest = 0,
  onConnect,
}: {
  status: Status & { state: "open" };
  onStatus: (status: Status) => void;
  section?: SettingsSection;
  setupRequest?: number;
  onConnect?: (target: SessionTarget) => void;
}) {
  const { t } = useI18n();
  const [selection, setSelection] = useState({ section: initial, setupRequest });
  const section = selection.setupRequest === setupRequest ? selection.section : initial;
  const selectSection = (section: SettingsSection) => setSelection({ section, setupRequest });
  return (
    <main id="main" tabIndex={-1} className="h-full overflow-y-auto focus:outline-none">
      <div className="mx-auto max-w-3xl px-4 py-6 sm:px-6 sm:py-8">
        <h1 className="ui-display text-3xl">{t("settings.title")}</h1>
        <div
          role="tablist"
          aria-label={t("settings.title")}
          className="mt-5 flex w-full max-w-full gap-1 rounded-xl bg-inset p-1 sm:w-fit"
        >
          {sections.map((id) => {
            const Icon = sectionIcons[id];
            const label = t(`settings.section.${id}`);
            return (
              <button
                key={id}
                id={`settings-tab-${id}`}
                type="button"
                role="tab"
                aria-label={label}
                title={label}
                tabIndex={section === id ? 0 : -1}
                aria-selected={section === id}
                aria-controls="settings-panel"
                onClick={() => selectSection(id)}
                onKeyDown={(event) => {
                  const index = sections.indexOf(id);
                  const next =
                    event.key === "Home"
                      ? sections[0]
                      : event.key === "End"
                        ? sections.at(-1)
                        : event.key === "ArrowRight"
                          ? sections[(index + 1) % sections.length]
                          : event.key === "ArrowLeft"
                            ? sections[(index + sections.length - 1) % sections.length]
                            : undefined;
                  if (!next) return;
                  event.preventDefault();
                  selectSection(next);
                  document.getElementById(`settings-tab-${next}`)?.focus();
                }}
                className="inline-flex min-w-0 flex-1 items-center justify-center gap-2 rounded-lg aria-selected:flex-auto border-(length:--scoplen-border-width) border-transparent px-2 py-2 sm:flex-auto sm:px-3 text-sm text-muted-foreground transition-[background-color,color,box-shadow] duration-(--duration-state) hover:text-foreground aria-selected:border-border aria-selected:bg-raised aria-selected:font-medium aria-selected:text-foreground aria-selected:shadow-(--scoplen-shadow-control)"
              >
                <Icon aria-hidden="true" className="size-4 shrink-0" />
                <span className={section === id ? "truncate" : "hidden sm:inline"}>{label}</span>
              </button>
            );
          })}
        </div>
        <div
          className="scoplen-rise"
          key={section}
          id="settings-panel"
          role="tabpanel"
          aria-labelledby={`settings-tab-${section}`}
          tabIndex={0}
        >
          {section === "appearance" ? <Appearance /> : null}
          {section === "terminal" ? <TerminalSettings /> : null}
          {section === "data" ? (
            <>
              <PassphraseSettings status={status} onStatus={onStatus} />
              <InventoryTransferSettings />
              <TeamInventoryImportSettings onConnect={onConnect} />
            </>
          ) : null}
          {section === "updates" ? <UpdateSettings /> : null}
          {section === "personal" ? <PersonalSettings onConnect={onConnect} setupRequest={setupRequest} /> : null}
        </div>
      </div>
    </main>
  );
}

/**
 * The theme, chosen by looking: each choice is a small live window in that
 * theme. Then light, dark, or the system's, for themes that have both.
 */
function Appearance() {
  const { t } = useI18n();
  const { appearance, scheme, setAppearance } = useAppearance();
  const darkOnly = themes.find((theme) => theme.id === appearance.theme)?.schemes.length === 1;

  return (
    <section aria-labelledby="appearance-title" className="mt-8">
      <h2 id="appearance-title" className="sr-only">
        {t("settings.appearance.title")}
      </h2>
      <fieldset className="m-0 border-0 p-0">
        <legend className="mb-3 p-0 text-sm font-medium">{t("settings.appearance.theme")}</legend>
        <div className="grid grid-cols-2 gap-3 min-[440px]:grid-cols-3 sm:grid-cols-5">
          {themes.map((theme) => (
            <ThemeChoice
              key={theme.id}
              id={theme.id}
              checked={theme.id === appearance.theme}
              scheme={resolveScheme({ theme: theme.id, scheme: appearance.scheme }, scheme)}
              onChoose={() => setAppearance({ ...appearance, theme: theme.id })}
            />
          ))}
        </div>
      </fieldset>
      <div className="mt-6 max-w-lg">
        <Segmented<SchemeChoice>
          legend={t("settings.appearance.scheme")}
          value={appearance.scheme}
          onChange={(next) => setAppearance({ ...appearance, scheme: next })}
          options={[
            { value: "system", label: t("settings.appearance.scheme.system") },
            { value: "light", label: t("settings.appearance.scheme.light") },
            { value: "dark", label: t("settings.appearance.scheme.dark") },
          ]}
        />
        {darkOnly ? <p className="mt-2 text-sm text-muted-foreground">{t("settings.appearance.darkOnly")}</p> : null}
      </div>
      <Language />
    </section>
  );
}

function ThemeChoice({
  id,
  checked,
  scheme,
  onChoose,
}: {
  id: ThemeId;
  checked: boolean;
  scheme: "light" | "dark";
  onChoose: () => void;
}) {
  const { t } = useI18n();
  return (
    <label className="group flex cursor-pointer flex-col gap-2 rounded-lg p-1 has-focus-visible:outline-2 has-focus-visible:outline-ring">
      <input
        type="radio"
        name="theme"
        value={id}
        aria-description={t(`settings.theme.${id}.description`)}
        checked={checked}
        onChange={onChoose}
        className="sr-only"
      />
      <span
        aria-hidden="true"
        data-theme={id}
        data-scheme={scheme}
        className={[
          "relative flex h-24 flex-col gap-1.5 overflow-hidden rounded-lg border-(length:--scoplen-border-width) border-border p-2.5",
          "transition-transform duration-(--duration-state) ease-(--ease-spring) group-hover:-translate-y-0.5",
          checked ? "outline-2 outline-offset-2 outline-primary" : "",
        ].join(" ")}
      >
        <span className="flex items-center gap-1.5">
          <Mark size="0.875rem" className="text-primary" />
          <span className="h-1.5 w-10 rounded-full bg-inset" />
        </span>
        <span className="flex items-center gap-1.5 rounded-md border-(length:--scoplen-border-width) border-border bg-raised px-1.5 py-1 shadow-(--scoplen-shadow-card)">
          <HostEgg seed={`${id}-a`} size="0.875rem" active />
          <span className="h-1.5 w-12 rounded-full bg-foreground/60" />
        </span>
        <span className="flex items-center gap-1.5 px-1.5">
          <HostEgg seed={`${id}-b`} size="0.875rem" />
          <span className="h-1.5 w-9 rounded-full bg-muted-foreground/40" />
        </span>
        <span className="ui-control absolute right-2.5 bottom-2.5 rounded-sm bg-primary px-2 py-0.5 text-[0.625rem] font-medium text-primary-foreground">
          {t("session.connect")}
        </span>
      </span>
      <span className="flex items-center gap-1.5 px-0.5 text-sm font-medium">
        {t(`settings.theme.${id}`)}
        {checked ? <Check aria-hidden="true" className="size-4 text-primary" /> : null}
      </span>
    </label>
  );
}

/** The interface language; each language is named in itself. */
function Language() {
  const { t } = useI18n();
  const { choice, setChoice } = useLanguage();
  const names: Record<LanguageChoice, string> = {
    system: t("settings.language.system"),
    en: "English",
    "zh-Hans": "简体中文",
  };
  return (
    <div className="mt-6 max-w-lg">
      <Segmented<LanguageChoice>
        legend={t("settings.language")}
        value={choice}
        onChange={setChoice}
        options={languageChoices.map((value) => ({ value, label: names[value] }))}
      />
    </div>
  );
}
