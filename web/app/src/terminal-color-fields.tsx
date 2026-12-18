// SPDX-License-Identifier: Apache-2.0
import { useI18n } from "./i18n";
import { ansiNames, surfaceColors, type SurfaceColor, type TerminalColors } from "./terminal-colors";

export function TerminalColorFields({
  colors,
  setColor,
}: {
  colors: TerminalColors;
  setColor: (which: SurfaceColor | number, value: string) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="mt-4 grid min-w-0 gap-6 sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <fieldset className="m-0 min-w-0 border-0 p-0">
        <legend className="mb-2 p-0 text-sm font-medium">{t("settings.terminal.surface")}</legend>
        <div className="flex flex-col gap-1">
          {surfaceColors.map((name) => (
            <ColorField
              key={name}
              label={t(`settings.terminal.color.${name}`)}
              value={colors[name]}
              onChange={(value) => setColor(name, value)}
            />
          ))}
        </div>
      </fieldset>
      <fieldset className="m-0 min-w-0 border-0 p-0">
        <legend className="mb-2 p-0 text-sm font-medium">{t("settings.terminal.ansi")}</legend>
        <div className="grid grid-cols-1 gap-x-4 sm:grid-cols-2 gap-y-1">
          {ansiNames.map((name, index) => (
            <ColorField
              key={name}
              label={t(`settings.terminal.color.${name}`)}
              value={colors.ansi[index]!}
              onChange={(value) => setColor(index, value)}
            />
          ))}
          {ansiNames.map((name, index) => (
            <ColorField
              key={`bright-${name}`}
              label={t("settings.terminal.color.bright", { color: t(`settings.terminal.color.${name}`) })}
              value={colors.ansi[index + 8]!}
              onChange={(value) => setColor(index + 8, value)}
            />
          ))}
        </div>
      </fieldset>
    </div>
  );
}

/** One color: a swatch that opens the system color picker, and its hex value. */
function ColorField({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  return (
    <label className="flex min-w-0 items-center gap-2.5 rounded-md px-1.5 py-1 text-sm hover:bg-inset has-focus-visible:outline-2 has-focus-visible:outline-ring">
      <span className="relative size-6 shrink-0 overflow-hidden rounded-full border-(length:--scoplen-border-width) border-border-strong shadow-(--scoplen-shadow-card)">
        <span aria-hidden="true" className="absolute inset-0" style={{ background: value }} />
        <input
          type="color"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          className="absolute inset-0 size-full cursor-pointer opacity-0"
        />
      </span>
      <span className="min-w-0 flex-1 break-words">{label}</span>
      <output className="max-w-[38%] shrink-0 truncate font-mono text-xs text-muted-foreground uppercase" title={value}>
        {value}
      </output>
    </label>
  );
}

/** A tiny terminal for a scheme card: a prompt, a command, and its colors as a strip. */
export function MiniTerminal({ colors, className }: { colors: TerminalColors; className?: string }) {
  const c = colors.ansi;
  return (
    <span
      aria-hidden="true"
      className={`flex h-20 flex-col justify-between rounded-lg border-(length:--scoplen-border-width) border-border p-2.5 font-mono text-[0.625rem] leading-4 ${className ?? ""}`}
      style={{ background: colors.background, color: colors.foreground }}
    >
      <span className="block truncate">
        ~$ ls <span className="inline-block h-3 w-1.5 translate-y-0.5" style={{ background: colors.cursor }} />
      </span>
      <span className="block truncate">logs/ run.sh app.yml</span>
      <span className="flex gap-0.5">
        {c.slice(1, 7).map((color, i) => (
          <span key={i} className="h-1.5 flex-1 rounded-full" style={{ background: color }} />
        ))}
      </span>
    </span>
  );
}
