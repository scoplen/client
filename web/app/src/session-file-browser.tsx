// SPDX-License-Identifier: Apache-2.0
import { IconButton, SearchField, Select, useContextMenu } from "@scoplen/ui";
import { ArrowDown, ArrowUp, Copy, Eye, EyeOff, File, Folder, TextCursorInput } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { useI18n } from "./i18n";
import type { RemoteFileEntry } from "./ipc/bindings";

const orders = ["name", "size", "type"] as const;
type Order = (typeof orders)[number];
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Display labels may be shortened or lossy. Only offer the original, single-line path. */
export function plainRemotePath(path: number[]) {
  try {
    const text = decoder.decode(Uint8Array.from(path));
    return /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(text) ? null : text;
  } catch {
    return null;
  }
}

function suffix(name: string) {
  const index = name.lastIndexOf(".");
  return index <= 0 ? "" : name.slice(index + 1);
}

function compareSize(left: string, right: string) {
  // The server sends canonical decimal u64s, including values above Number.MAX_SAFE_INTEGER.
  return left.length - right.length || (left < right ? -1 : left > right ? 1 : 0);
}

export function useFileView(entries: RemoteFileEntry[]) {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [showHidden, setShowHidden] = useState(true);
  const [order, setOrder] = useState<Order>("name");
  const [descending, setDescending] = useState(false);
  const files = useMemo(
    () =>
      entries.map((entry) => {
        // The server shortens labels. Use only the final component, even if an ancestor is not UTF-8.
        const start = entry.path.lastIndexOf(47) + 1;
        const name = plainRemotePath(entry.path.slice(start)) ?? entry.name;
        return { entry, name, hidden: entry.path[start] === 46 };
      }),
    [entries],
  );
  const visible = useMemo(() => {
    const needle = query.toLocaleLowerCase(locale);
    const matches = files.filter(
      ({ name, hidden }) => (showHidden || !hidden) && (!needle || name.toLocaleLowerCase(locale).includes(needle)),
    );
    const collator = new Intl.Collator(locale, { numeric: true, sensitivity: "base" });
    const sign = descending ? -1 : 1;
    matches.sort(({ entry: a, name: left }, { entry: b, name: right }) => {
      if ((a.kind === "directory") !== (b.kind === "directory")) return a.kind === "directory" ? -1 : 1;
      if (order === "size" && a.kind !== "directory") {
        if ((a.sizeBytes === null) !== (b.sizeBytes === null)) return a.sizeBytes === null ? 1 : -1;
        if (a.sizeBytes !== null && b.sizeBytes !== null) {
          const size = compareSize(a.sizeBytes, b.sizeBytes);
          if (size) return sign * size;
        }
      }
      if (order === "type" && a.kind !== "directory") {
        const type = collator.compare(a.kind, b.kind) || collator.compare(suffix(left), suffix(right));
        if (type) return sign * type;
      }
      return sign * collator.compare(left, right);
    });
    return matches.map(({ entry }) => entry);
  }, [query, files, showHidden, order, descending, locale]);
  return {
    visible,
    showSizes: order === "size",
    clear: () => setQuery(""),
    reveal: () => {
      setQuery("");
      setShowHidden(true);
    },
    toolbar: (
      <div className="flex shrink-0 flex-wrap items-center gap-1 border-b border-border px-2 pb-2">
        <SearchField
          label={t("session.files.filter")}
          placeholder={t("session.files.filter")}
          clearLabel={t("session.files.clearFilter")}
          value={query}
          onChange={setQuery}
          className="min-w-24 flex-1"
        />
        <IconButton
          label={t("session.files.showHidden")}
          pressed={showHidden}
          onClick={() => setShowHidden(!showHidden)}
        >
          {showHidden ? (
            <Eye aria-hidden="true" className="size-4" />
          ) : (
            <EyeOff aria-hidden="true" className="size-4" />
          )}
        </IconButton>
        <Select<Order>
          label={t("session.files.sort")}
          value={order}
          options={orders.map((value) => ({
            value,
            label: t(`session.files.sort.${value}`),
          }))}
          onValueChange={(value) => {
            setOrder(value);
            setDescending(value === "size");
          }}
        />
        <IconButton
          label={t(descending ? "session.files.ascending" : "session.files.descending")}
          onClick={() => setDescending(!descending)}
        >
          {descending ? (
            <ArrowDown aria-hidden="true" className="size-4" />
          ) : (
            <ArrowUp aria-hidden="true" className="size-4" />
          )}
        </IconButton>
      </div>
    ),
  };
}

export function FileRow({
  entry,
  revealed,
  rowRef,
  children,
  onCopy,
  onInsertPath,
  disabled,
}: {
  entry: RemoteFileEntry;
  revealed: boolean;
  rowRef?: React.Ref<HTMLLIElement>;
  children: ReactNode;
  onCopy: (path: string) => void;
  onInsertPath?: (path: string) => void;
  disabled: boolean;
}) {
  const { t } = useI18n();
  const menu = useContextMenu();
  const Icon = entry.kind === "directory" ? Folder : File;
  const path = useMemo(() => plainRemotePath(entry.path), [entry.path]);
  const openMenu = (event: React.MouseEvent) => {
    if (disabled || !path) return;
    const row = event.currentTarget.closest("li");
    menu(event, [
      {
        label: t("session.files.copyPath"),
        icon: <Copy className="size-4" />,
        onSelect: () => {
          if (row?.isConnected) onCopy(path);
        },
      },
      ...(onInsertPath
        ? [
            {
              label: t(path.startsWith("./") ? "session.files.insertHomePath" : "session.files.insertPath"),
              icon: <TextCursorInput className="size-4" />,
              onSelect: () => {
                if (row?.isConnected) onInsertPath(path);
              },
            },
          ]
        : []),
    ]);
  };
  return (
    <li
      ref={rowRef}
      aria-current={revealed ? "true" : undefined}
      onContextMenu={openMenu}
      className={`flex min-w-0 items-center gap-0.5 border-b border-border/50 px-1 py-1.5 last:border-0 [&>button[aria-label]]:size-7 ${revealed ? "rounded-md bg-inset" : ""}`}
    >
      {path ? (
        <IconButton
          label={t("session.files.pathActions", { name: entry.name })}
          aria-haspopup="menu"
          disabled={disabled}
          onClick={openMenu}
        >
          <Icon aria-hidden="true" className="size-4" />
        </IconButton>
      ) : (
        <span className="grid size-7 shrink-0 place-items-center text-muted-foreground">
          <Icon aria-hidden="true" className="size-4" />
        </span>
      )}
      {children}
    </li>
  );
}
