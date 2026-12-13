// SPDX-License-Identifier: Apache-2.0
import { ContextMenuProvider } from "@scoplen/ui";
import { isTauri } from "@tauri-apps/api/core";
import { useMemo, type ReactNode } from "react";
import { useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";

/** Keep the provider stable across renders and bind terminal reads to the current profile. */
export function useDesktopClipboard() {
  const commands = useProfileCommands();
  return useMemo(() => {
    if (!isTauri()) return null;
    return {
      async readText() {
        if (navigator.userActivation?.isActive === false) throw new Error("clipboardUnavailable");
        const result = await commands.pasteText();
        if (result.status !== "ok") throw new Error("clipboardUnavailable");
        return result.data;
      },
      writeText: (text: string) => navigator.clipboard.writeText(text),
    };
  }, [commands]);
}

/** The application's own context menus, in the interface language. */
export function Menus({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const clipboard = useDesktopClipboard();
  return (
    <ContextMenuProvider
      readClipboardText={clipboard?.readText}
      editLabels={{ cut: t("menu.cut"), copy: t("menu.copy"), paste: t("menu.paste"), selectAll: t("menu.selectAll") }}
    >
      {children}
    </ContextMenuProvider>
  );
}
