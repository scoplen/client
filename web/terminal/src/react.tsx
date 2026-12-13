// SPDX-License-Identifier: Apache-2.0
import { forwardRef, useImperativeHandle, useLayoutEffect, useRef, type HTMLAttributes } from "react";
import {
  DEFAULT_MAX_INPUT_BYTES,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_MAX_PENDING_WRITES,
  ScoplenTerminalElement,
  defineTerminalElement,
} from "./terminal-element";
import type {
  TerminalBytes,
  TerminalClipboard,
  TerminalError,
  TerminalProfile,
  TerminalSink,
  TerminalSize,
  TerminalSource,
} from "./types";

export interface TerminalProps extends Omit<HTMLAttributes<ScoplenTerminalElement>, "onError" | "onInput"> {
  source?: TerminalSource | null;
  sink?: TerminalSink | null;
  broadcastSink?: TerminalSink | null;
  clipboard?: TerminalClipboard | null;
  reviewPaste?: ScoplenTerminalElement["reviewPaste"];
  profile?: TerminalProfile;
  maxOutputBytes?: number;
  maxInputBytes?: number;
  maxPendingWrites?: number;
  readOnly?: boolean;
  onTerminalInput?: (bytes: TerminalBytes) => void;
  onTerminalBroadcastInput?: (bytes: TerminalBytes) => void;
  onTerminalBroadcastState?: (enabled: boolean) => void;
  onTerminalOutput?: (bytes: TerminalBytes) => void;
  onTerminalError?: (error: TerminalError) => void;
  onTerminalComplete?: () => void;
  onTerminalSelection?: (text: string) => void;
  onTerminalScrollback?: (linesBelow: number) => void;
  /** The live renderer parsed a bell. The host chooses how to present it. */
  onTerminalBell?: () => void;
  /** The grid changed size; a session passes it on to the remote terminal. */
  onTerminalResize?: (size: TerminalSize) => void;
}

/** React binding for the binary custom element; it contains no IPC or client state. */
export const Terminal = forwardRef<ScoplenTerminalElement, TerminalProps>(function Terminal(
  {
    source = null,
    sink = null,
    broadcastSink = null,
    clipboard = null,
    reviewPaste = null,
    profile,
    maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
    maxInputBytes = DEFAULT_MAX_INPUT_BYTES,
    maxPendingWrites = DEFAULT_MAX_PENDING_WRITES,
    readOnly = false,
    onTerminalInput,
    onTerminalBroadcastInput,
    onTerminalBroadcastState,
    onTerminalOutput,
    onTerminalError,
    onTerminalComplete,
    onTerminalSelection,
    onTerminalScrollback,
    onTerminalBell,
    onTerminalResize,
    children,
    ...attributes
  },
  forwardedRef,
) {
  const elementRef = useRef<ScoplenTerminalElement | null>(null);

  useLayoutEffect(() => {
    const element = elementRef.current;
    if (!element) {
      return;
    }
    const input = (event: Event) => onTerminalInput?.((event as CustomEvent<TerminalBytes>).detail.slice());
    const broadcastInput = (event: Event) =>
      onTerminalBroadcastInput?.((event as CustomEvent<TerminalBytes>).detail.slice());
    const broadcastState = (event: Event) => onTerminalBroadcastState?.((event as CustomEvent<boolean>).detail);
    const output = (event: Event) => onTerminalOutput?.((event as CustomEvent<TerminalBytes>).detail.slice());
    const error = (event: Event) => onTerminalError?.((event as CustomEvent<TerminalError>).detail);
    const complete = () => onTerminalComplete?.();
    const resize = (event: Event) => onTerminalResize?.({ ...(event as CustomEvent<TerminalSize>).detail });
    const selection = (event: Event) => onTerminalSelection?.((event as CustomEvent<string>).detail);
    const scrollback = (event: Event) => onTerminalScrollback?.((event as CustomEvent<number>).detail);
    const bell = () => onTerminalBell?.();
    element.addEventListener("terminal-input", input);
    element.addEventListener("terminal-broadcast-input", broadcastInput);
    element.addEventListener("terminal-broadcast-state", broadcastState);
    element.addEventListener("terminal-output", output);
    element.addEventListener("terminal-error", error);
    element.addEventListener("terminal-complete", complete);
    element.addEventListener("terminal-resize", resize);
    if (onTerminalSelection) element.addEventListener("terminal-selection", selection);
    if (onTerminalScrollback) element.addEventListener("terminal-scrollback", scrollback);
    if (onTerminalBell) element.addEventListener("terminal-bell", bell);
    return () => {
      element.removeEventListener("terminal-input", input);
      element.removeEventListener("terminal-broadcast-input", broadcastInput);
      element.removeEventListener("terminal-broadcast-state", broadcastState);
      element.removeEventListener("terminal-output", output);
      element.removeEventListener("terminal-error", error);
      element.removeEventListener("terminal-complete", complete);
      element.removeEventListener("terminal-resize", resize);
      element.removeEventListener("terminal-selection", selection);
      element.removeEventListener("terminal-scrollback", scrollback);
      element.removeEventListener("terminal-bell", bell);
    };
  }, [
    onTerminalInput,
    onTerminalBroadcastInput,
    onTerminalBroadcastState,
    onTerminalOutput,
    onTerminalError,
    onTerminalComplete,
    onTerminalResize,
    onTerminalSelection,
    onTerminalScrollback,
    onTerminalBell,
  ]);

  useLayoutEffect(() => {
    defineTerminalElement();
    const element = elementRef.current;
    if (!element) {
      return;
    }
    element.sink = sink;
    element.readOnly = readOnly;
    element.broadcastSink = broadcastSink;
    element.clipboard = clipboard;
    element.reviewPaste = reviewPaste;
    if (profile) {
      element.profile = profile;
    }
    element.maxOutputBytes = maxOutputBytes;
    element.maxInputBytes = maxInputBytes;
    element.maxPendingWrites = maxPendingWrites;
  }, [sink, broadcastSink, clipboard, reviewPaste, profile, maxOutputBytes, maxInputBytes, maxPendingWrites, readOnly]);

  // A subscription can immediately emit a query for the newly assigned sink.
  useLayoutEffect(() => {
    const element = elementRef.current;
    if (element) element.source = source;
  }, [source]);

  // A callback ref may immediately send input through the configured source and sink.
  useImperativeHandle(forwardedRef, () => elementRef.current as ScoplenTerminalElement, []);

  return (
    <scoplen-terminal {...attributes} ref={elementRef}>
      {children}
    </scoplen-terminal>
  );
});

declare module "react" {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace JSX {
    interface IntrinsicElements {
      "scoplen-terminal": import("react").HTMLAttributes<ScoplenTerminalElement> &
        import("react").RefAttributes<ScoplenTerminalElement>;
    }
  }
}

export type {
  TerminalBytes,
  TerminalClipboard,
  TerminalError,
  TerminalProfile,
  TerminalSink,
  TerminalSize,
  TerminalSource,
};
