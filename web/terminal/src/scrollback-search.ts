// SPDX-License-Identifier: Apache-2.0
import { SearchAddon, type ISearchOptions } from "@xterm/addon-search";
import type { IBuffer, IBufferLine, Terminal } from "@xterm/xterm";

// SearchAddon 0.16 stops searching a row after the first partial word, even
// when a later occurrence is a complete word. Use only fixed boundaries
// and fully escaped literal text. Underscores remain part of identifiers.
const separators = "\\s!-/:-@\\[-\\^\\x60{-~";
function escapedLiteral(term: string): string {
  return term.replace(/[.*+?^$(){}|[\]\\]/g, "\\$&");
}

export function searchArguments(term: string, options?: ISearchOptions): [string, ISearchOptions?] {
  if (!options?.wholeWord || options.regex) return [term, options];
  const pattern = "(?<![^" + separators + "])" + escapedLiteral(term) + "(?![^" + separators + "])";
  try {
    // Earlier WebKit releases lack lookbehind. Retain native search there.
    new RegExp(pattern);
  } catch {
    return [term, options];
  }
  return [pattern, { ...options, regex: true, wholeWord: false }];
}

export function containsWholeWord(text: string, term: string) {
  return new RegExp("(?:^|[" + separators + "])" + escapedLiteral(term) + "(?:$|[" + separators + "])").test(text);
}

/** Treat the first retained row as the start of the searchable text. */
export class ScrollbackSearch extends SearchAddon {
  override activate(terminal: Terminal): void {
    const views = new WeakMap<IBuffer, IBuffer>();
    const active = () => {
      const buffer = terminal.buffer.active;
      const cached = views.get(buffer);
      if (cached) return cached;
      // SearchAddon 0.16 walks past row zero after the start scrolls out.
      // Also stop read-ahead at the last line. xterm 6's circular buffer
      // can otherwise return the first line again at index length.
      const getLine = (row: number): IBufferLine | undefined => {
        if (row < 0 || row >= buffer.length) return undefined;
        const line = buffer.getLine(row);
        if (row !== 0 || !line?.isWrapped) return line;
        return Object.create(line, { isWrapped: { value: false } });
      };
      const view: IBuffer = Object.create(buffer, { getLine: { value: getLine } });
      views.set(buffer, view);
      return view;
    };
    const buffers = Object.create(terminal.buffer, { active: { get: active } });
    // SearchAddon invalidates cached lines on cursor movement, line feeds
    // and resize. Erase, same-width overwrite and clear can skip all three.
    const onChange: Terminal["onCursorMove"] = (listener) => {
      const subscriptions = [
        terminal.onCursorMove(listener),
        terminal.onWriteParsed(listener),
        terminal.onScroll(() => listener()),
      ];
      return { dispose: () => subscriptions.forEach((subscription) => subscription.dispose()) };
    };
    super.activate(Object.create(terminal, { buffer: { value: buffers }, onCursorMove: { value: onChange } }));
  }
}
