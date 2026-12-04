// SPDX-License-Identifier: Apache-2.0
import { ScoplenTerminalElement, type TerminalBytes } from "@scoplen/terminal";

interface Recording {
  columns: number;
  rows: number;
  phases: { input: string; output: string }[];
}

export async function expectRecordedSession(
  fixture: Recording,
  checkpoints: { keys: string; rows: string[]; afterPhase?: number }[],
) {
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addListener() {},
    removeListener() {},
    addEventListener() {},
    removeEventListener() {},
  }));
  const terminal = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  document.body.append(terminal);
  try {
    await terminal.restore({ version: 1, columns: fixture.columns, rows: fixture.rows, data: "" });
    const errors: unknown[] = [];
    terminal.addEventListener("terminal-error", (e) => errors.push((e as CustomEvent).detail));
    let emit!: (bytes: TerminalBytes) => void;
    terminal.source = {
      subscribe(onChunk) {
        emit = onChunk;
      },
    };
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    let next = 1;
    let pending = "";
    terminal.sink = (bytes) => {
      const phase = fixture.phases[next];
      expect(phase, "unexpected input after the last recorded checkpoint").toBeDefined();
      pending += decoder.decode(bytes, { stream: true });
      expect(phase.input.startsWith(pending), "terminal input differs from the SSH recording").toBe(true);
      if (pending.length !== phase.input.length) return;
      pending = "";
      next++;
      emit(Uint8Array.from(phase.output, (byte) => byte.charCodeAt(0)));
    };
    let copied = "";
    terminal.clipboard = {
      readText: async () => "",
      writeText: async (text) => {
        copied = text;
      },
    };
    emit(Uint8Array.from(fixture.phases[0]!.output, (byte) => byte.charCodeAt(0)));
    for (const checkpoint of checkpoints) {
      if (checkpoint.keys) await terminal.send(encoder.encode(checkpoint.keys));
      // A program can wait for the renderer's protocol reply before drawing its next screen.
      if (checkpoint.afterPhase !== undefined) {
        await vi.waitFor(() => expect(next - 1).toBe(checkpoint.afterPhase));
      }
      const snapshot = await terminal.serialize();
      expect([snapshot.columns, snapshot.rows]).toEqual([fixture.columns, fixture.rows]);
      expect(await terminal.copyAll()).toBe(true);
      // Copy all includes scrollback. At the live bottom, the last gridful is the displayed screen.
      const visible = copied
        .replaceAll("\r\n", "\n")
        .split("\n")
        .slice(-snapshot.rows)
        .map((line) => line.trimEnd());
      expect(visible).toEqual([...checkpoint.rows, ...Array<string>(snapshot.rows - checkpoint.rows.length).fill("")]);
    }
    expect(next).toBe(fixture.phases.length);
    expect(pending).toBe("");
    expect(errors).toEqual([]);
  } finally {
    terminal.remove();
    vi.unstubAllGlobals();
  }
}
