// SPDX-License-Identifier: Apache-2.0
import { WebglAddon } from "@xterm/addon-webgl";
import type { IDisposable, Terminal } from "@xterm/xterm";
import type { Unicode15Provider } from "./unicode15";

function alignDomCells(terminal: Terminal, unicode: Unicode15Provider) {
  const rows = terminal.element?.querySelector(".xterm-rows");
  if (!rows || typeof MutationObserver === "undefined") return;
  // Browsers suppress soft hyphens and shape joined emoji across cells.
  // xterm 6's letter spacing alone cannot preserve these spans' grid width.
  // Selection and link redraws also replace spans outside xterm's onRender.
  const observer = new MutationObserver((changes) => {
    for (const change of changes) {
      change.addedNodes.forEach((span) => {
        if (!(span instanceof HTMLSpanElement) || !/[\u00ad\u200d]/u.test(span.textContent)) return;
        let cells = 0;
        for (const character of span.textContent) cells += unicode.wcwidth(character.codePointAt(0)!);
        if (cells) span.style.width = (100 * cells) / terminal.cols + "%";
      });
    }
  });
  observer.observe(rows, { childList: true, subtree: true });
  return { dispose: () => observer.disconnect() };
}

export function installRenderer(terminal: Terminal, unicode: Unicode15Provider): IDisposable {
  let alignment: IDisposable | undefined;
  if (typeof WebGL2RenderingContext !== "undefined") {
    let renderer: WebglAddon | undefined;
    try {
      renderer = new WebglAddon();
      renderer.onContextLoss(() => {
        renderer?.dispose();
        alignment = alignDomCells(terminal, unicode);
      });
      terminal.loadAddon(renderer);
    } catch {
      // A WebGL2 API can be present while the system refuses another context.
      renderer?.dispose();
      alignment = alignDomCells(terminal, unicode);
    }
  } else {
    alignment = alignDomCells(terminal, unicode);
  }
  return { dispose: () => alignment?.dispose() };
}
