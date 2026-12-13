// SPDX-License-Identifier: Apache-2.0
import { render, act } from "@testing-library/react";
import { createRef } from "react";
import { Terminal } from "@scoplen/terminal/react";
import type { ScoplenTerminalElement, TerminalBytes, TerminalClipboard, TerminalSink } from "@scoplen/terminal";

afterEach(() => {
  document.body.replaceChildren();
});

const flush = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

describe("Terminal React binding", () => {
  it("attaches a callback ref once with the configured transport and preserves it across renders", async () => {
    const sink = vi.fn<(bytes: TerminalBytes) => void>();
    const source = { subscribe: vi.fn() };
    const attach = vi.fn((element: ScoplenTerminalElement | null) => {
      if (element) void element.paste("once");
    });
    const view = render(<Terminal ref={attach} sink={sink} source={source} />);
    const element = view.container.firstElementChild;
    expect(attach.mock.calls).toEqual([[element]]);
    await act(flush);
    expect(sink.mock.calls.map(([bytes]) => Array.from(bytes))).toEqual([Array.from(new TextEncoder().encode("once"))]);
    view.rerender(<Terminal ref={attach} sink={sink} source={source} profile={{ scrollback: 16 }} />);
    expect(attach.mock.calls).toEqual([[element]]);
    const replacement = vi.fn();
    view.rerender(<Terminal ref={replacement} sink={sink} source={source} />);
    expect(attach.mock.calls).toEqual([[element], [null]]);
    expect(replacement.mock.calls).toEqual([[element]]);
    view.unmount();
    expect(replacement.mock.calls).toEqual([[element], [null]]);
    expect(source.subscribe).toHaveBeenCalledOnce();
    expect(sink).toHaveBeenCalledOnce();
  });

  it("runs callback-ref cleanup once when the terminal leaves the view", () => {
    const cleanup = vi.fn();
    const attach = vi.fn(() => cleanup);
    const view = render(<Terminal ref={attach} />);
    view.rerender(<Terminal ref={attach} readOnly />);
    expect(cleanup).not.toHaveBeenCalled();
    view.unmount();
    expect(cleanup).toHaveBeenCalledOnce();
    expect(attach).toHaveBeenCalledOnce();
  });

  it("uses the new sink for a device query emitted synchronously by each subscription", async () => {
    vi.stubGlobal("matchMedia", () => ({ matches: false, addListener() {}, removeListener() {} }));
    try {
      const replies: string[] = [];
      const renderSession = (name: string) => (
        <Terminal
          source={{ subscribe: (emit) => emit(new TextEncoder().encode("\x1b[?15n")) }}
          sink={(bytes) => {
            replies.push(name + new TextDecoder().decode(bytes));
          }}
        />
      );
      const view = render(renderSession("first"));
      await vi.waitFor(() => expect(replies).toEqual(["first\x1b[?11n"]));
      view.rerender(renderSession("second"));
      await vi.waitFor(() => expect(replies).toEqual(["first\x1b[?11n", "second\x1b[?11n"]));
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("passes binary source/sink and cleans up its source on unmount", async () => {
    let cancelled = 0;
    let emit: ((bytes: TerminalBytes) => void) | undefined;
    const source = {
      subscribe(onChunk: (bytes: TerminalBytes) => void) {
        emit = onChunk;
        onChunk(new Uint8Array([7]));
        return () => {
          cancelled += 1;
        };
      },
    };
    const writes: number[][] = [];
    const outputs: number[][] = [];
    const view = render(
      <Terminal
        source={source}
        sink={(bytes) => {
          writes.push([...bytes]);
        }}
        onTerminalOutput={(bytes) => outputs.push([...bytes])}
      />,
    );
    const element = view.container.firstElementChild;
    expect(element).toBeInstanceOf(HTMLElement);
    expect(outputs).toEqual([[7]]);
    emit?.(new Uint8Array([0, 255]));
    (element as HTMLElement).dispatchEvent(new KeyboardEvent("keydown", { key: "x", bubbles: true }));
    await act(flush);
    expect(outputs).toEqual([[7], [0, 255]]);
    expect(writes).toEqual([[120]]);
    view.unmount();
    expect(cancelled).toBe(1);
  });

  it("updates the profile without restarting the same source", () => {
    const unsubscribe = vi.fn();
    const subscribe = vi.fn(() => ({ unsubscribe }));
    const source = { subscribe };
    const ref = createRef<ScoplenTerminalElement>();
    const view = render(<Terminal ref={ref} source={source} profile={{ scrollback: 12 }} />);
    expect(subscribe).toHaveBeenCalledOnce();

    view.rerender(<Terminal ref={ref} source={source} profile={{ scrollback: 24 }} />);
    expect(ref.current?.profile.scrollback).toBe(24);
    expect(subscribe).toHaveBeenCalledOnce();
    expect(unsubscribe).not.toHaveBeenCalled();

    view.unmount();
    expect(unsubscribe).toHaveBeenCalledOnce();
  });

  it("passes profile, clipboard, broadcast sink, and broadcast events", async () => {
    const ref = createRef<ScoplenTerminalElement>();
    const primary: number[][] = [];
    const broadcast: number[][] = [];
    const clipboard: TerminalClipboard = { readText: async () => "unused" };
    const broadcastSink: TerminalSink = (bytes) => {
      broadcast.push([...bytes]);
    };
    const states: boolean[] = [];
    render(
      <Terminal
        ref={ref}
        sink={(bytes) => {
          primary.push([...bytes]);
        }}
        broadcastSink={broadcastSink}
        clipboard={clipboard}
        profile={{ scrollback: 12 }}
        onTerminalBroadcastState={(enabled) => states.push(enabled)}
      />,
    );

    await act(async () => {
      await ref.current?.setBroadcastInput(true, () => true);
      await ref.current?.send(new Uint8Array([9]));
    });
    expect(ref.current?.profile.scrollback).toBe(12);
    expect(ref.current?.clipboard).toBe(clipboard);
    expect(primary).toEqual([[9]]);
    expect(broadcast).toEqual([[9]]);
    expect(states).toEqual([true]);
  });
});
