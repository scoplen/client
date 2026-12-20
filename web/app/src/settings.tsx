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
  onSectionChange,
  setupRequest = 0,
  onConnect,
  teamEnabled = false,
}: {
  status: Status & { state: "open" };
  onStatus: (status: Status) => void;
  section?: SettingsSection;
  onSectionChange?: (section: SettingsSection) => void;
  setupRequest?: number;
  onConnect?: (target: SessionTarget) => void;
  /** Deployment capability discovered by the native account boundary. */
  teamEnabled?: boolean;
}) {
  const { t } = useI18n();
  const [selection, setSelection] = useState({ section: initial, setupRequest });
  const section = onSectionChange || selection.setupRequest !== setupRequest ? initial : selection.section;
  const selectSection = onSectionChange ?? ((section: SettingsSection) => setSelection({ section, setupRequest }));
  return (
    <main id="main" tabIndex={-1} className="flex h-full flex-col focus:outline-none">
      <div className="shrink-0 border-b border-border bg-raised/40">
        <div className="mx-auto flex max-w-4xl flex-wrap items-center justify-between gap-3 px-4 pt-4 sm:px-6">
          <h1 className="ui-display text-2xl sm:pb-4">{t("settings.title")}</h1>
          <div
            role="tablist"
            aria-label={t("settings.title")}
            className="flex w-full items-stretch justify-between gap-1 sm:w-auto sm:gap-2"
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
                  className="scoplen-section-tab relative inline-flex min-w-0 flex-auto flex-col items-center justify-center gap-1 border-b-2 border-transparent px-1 py-2 text-xs font-medium text-muted-foreground transition-colors duration-(--duration-state) hover:bg-inset hover:text-foreground focus-visible:-outline-offset-2 aria-selected:text-primary sm:flex-row sm:gap-2 sm:px-3 sm:py-4 sm:text-sm"
                >
                  <Icon aria-hidden="true" className="size-4 shrink-0" />
                  <span className="wrap-anywhere">{label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </div>
      <div
        className="scoplen-reveal min-h-0 flex-1 overflow-y-auto focus-visible:-outline-offset-2"
        key={section}
        id="settings-panel"
        role="tabpanel"
        aria-labelledby={`settings-tab-${section}`}
        tabIndex={0}
      >
        <div className="mx-auto max-w-4xl px-4 pb-8 sm:px-6">
          {section === "appearance" ? <Appearance /> : null}
          {section === "terminal" ? <TerminalSettings /> : null}
          {section === "data" ? (
            <>
              <PassphraseSettings status={status} onStatus={onStatus} />
              <InventoryTransferSettings />
              {teamEnabled ? <TeamInventoryImportSettings onConnect={onConnect} /> : null}
            </>
          ) : null}
          {section === "updates" ? <UpdateSettings /> : null}
          {section === "personal" ? (
            <PersonalSettings onConnect={onConnect} setupRequest={setupRequest} teamEnabled={teamEnabled} />
          ) : null}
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
    <section aria-labelledby="appearance-title" className="mt-6 sm:mt-8">
      <h2 id="appearance-title" className="sr-only">
        {t("settings.appearance.title")}
      </h2>
      <fieldset className="m-0 min-w-0 border-0 p-0">
        <legend className="mb-3 p-0 text-base font-medium">{t("settings.appearance.theme")}</legend>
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
      <div className="mt-6 grid gap-5 border-t border-border pt-5 md:grid-cols-2 md:gap-8">
        <div className="min-w-0">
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
      </div>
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
    <label className="group relative flex min-w-0 cursor-pointer flex-col gap-2 rounded-lg p-1 has-focus-visible:outline-2 has-focus-visible:outline-ring">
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
          "relative flex h-24 flex-col gap-1.5 overflow-hidden rounded-lg border-(length:--scoplen-border-width) border-border bg-background p-2.5",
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
        <span className="flex min-w-0 items-center gap-1.5 pl-1.5 pr-14">
          <HostEgg seed={`${id}-b`} size="0.875rem" />
          <span className="h-1.5 w-9 rounded-full bg-muted-foreground/40" />
        </span>
        <span className="ui-control absolute right-2.5 bottom-2.5 rounded-sm bg-primary px-2 py-0.5 text-[0.625rem] font-medium text-primary-foreground">
          {t("session.connect")}
        </span>
      </span>
      <span className="flex items-center justify-between gap-1.5 px-0.5 text-sm font-medium wrap-anywhere">
        {t(`settings.theme.${id}`)}
        {checked ? <Check aria-hidden="true" className="scoplen-reveal size-4 shrink-0 text-primary" /> : null}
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
    <div className="min-w-0">
      <Segmented<LanguageChoice>
        legend={t("settings.language")}
        value={choice}
        onChange={setChoice}
        options={languageChoices.map((value) => ({ value, label: names[value] }))}
      />
    </div>
  );
}
