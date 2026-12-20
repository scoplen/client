// SPDX-License-Identifier: Apache-2.0
import { ScoplenTerminalElement } from "@scoplen/terminal";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import { SessionSearch } from "../src/session-search";

beforeEach(() => {
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addListener() {},
    removeListener() {},
    addEventListener() {},
    removeEventListener() {},
  }));
});

afterEach(() => {
  cleanup();
  document.body.replaceChildren();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function fixture() {
  const element = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  const write = vi.fn();
  const subscribe = vi.fn((emit: (bytes: Uint8Array) => void) => {
    emit(new TextEncoder().encode("first token [x].*\r\nsecond token [x].*\r\nlast line"));
    return () => undefined;
  });
  element.source = { subscribe };
  element.sink = write;
  document.body.append(element);
  await element.serialize();
  return { element, write, subscribe };
}

function panel(element: ScoplenTerminalElement | null, onClose = vi.fn(), locale: "en" | "zh-Hans" = "en") {
  return (
    <I18nProvider locale={locale}>
      <SessionSearch open active terminal={{ current: element }} input={{ current: null }} onClose={onClose} />
    </I18nProvider>
  );
}

it("finds exact literal text through the public terminal export without writing input or replacing its source", async () => {
  const f = await fixture();
  const next = vi.spyOn(f.element, "findNext");
  const previous = vi.spyOn(f.element, "findPrevious");
  const original = f.element.getOutput();
  render(panel(f.element));
  const query = screen.getByRole("textbox", { name: "Find in terminal output" });
  expect(document.activeElement).toBe(query);
  await userEvent.type(query, "token [[x].*");
  await userEvent.keyboard("{Enter}");
  expect(next).toHaveBeenLastCalledWith("token [x].*", { caseSensitive: true, regex: false, wholeWord: false });
  expect(screen.getByRole("status").textContent).toBe("Match selected.");
  await userEvent.keyboard("{Shift>}{Enter}{/Shift}");
  expect(previous).toHaveBeenLastCalledWith("token [x].*", { caseSensitive: true, regex: false, wholeWord: false });
  await userEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(next).toHaveBeenCalledTimes(2);
  await userEvent.click(screen.getByRole("button", { name: "Previous" }));
  expect(previous).toHaveBeenCalledTimes(2);
  expect(f.write).not.toHaveBeenCalled();
  expect(f.subscribe).toHaveBeenCalledTimes(1);
  expect(f.element.getOutput()).toEqual(original);
});

it("toggles case sensitivity immediately and clears empty queries without sending terminal input", async () => {
  const f = await fixture();
  const clear = vi.spyOn(f.element, "clearSearch");
  render(panel(f.element));
  const query = screen.getByRole("textbox");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Next" }).disabled).toBe(true);
  await userEvent.type(query, "TOKEN [[x].*");
  await userEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(screen.getByRole("status").textContent).toBe("No matching text in retained output.");
  const toggle = screen.getByRole("button", { name: "Match case", pressed: true });
  await userEvent.click(toggle);
  expect(toggle.getAttribute("aria-pressed")).toBe("false");
  expect(document.activeElement).toBe(query);
  expect(screen.getByRole("status").textContent).toBe("Match selected.");
  await userEvent.keyboard("{Shift>}{Enter}{/Shift}");
  expect(screen.getByRole("status").textContent).toBe("Match selected.");
  await userEvent.click(toggle);
  expect(screen.getByRole("status").textContent).toBe("No matching text in retained output.");
  await userEvent.clear(query);
  expect(clear).toHaveBeenCalled();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Previous" }).disabled).toBe(true);
  expect(f.write).not.toHaveBeenCalled();
});

it("keeps the query and shows fixed text for thrown and unavailable public search calls", async () => {
  const f = await fixture();
  vi.spyOn(f.element, "findNext").mockImplementation(() => {
    throw new Error("private search diagnostic");
  });
  const view = render(panel(f.element));
  await userEvent.type(screen.getByRole("textbox"), "keep this query");
  await userEvent.click(screen.getByRole("button", { name: "Next" }));
  const message = "Search failed. Try again.";
  expect(screen.getByRole("alert").textContent).toBe(message);
  expect(screen.queryByText("private search diagnostic")).toBeNull();
  expect(screen.getByRole<HTMLInputElement>("textbox").value).toBe("keep this query");
  view.rerender(panel(null));
  await userEvent.click(screen.getByRole("button", { name: "Previous" }));
  expect(screen.getByRole("alert").textContent).toBe(message);
  expect(f.write).not.toHaveBeenCalled();
});

it("clears decorations on Escape and the labeled close action", async () => {
  const f = await fixture();
  const clear = vi.spyOn(f.element, "clearSearch");
  const close = vi.fn();
  render(panel(f.element, close));
  await userEvent.type(screen.getByRole("textbox"), "token");
  await userEvent.keyboard("{Enter}");
  clear.mockClear();
  await userEvent.keyboard("{Escape}");
  expect(clear).toHaveBeenCalledTimes(1);
  expect(close).toHaveBeenCalledTimes(1);
  screen.getByRole("button", { name: "Close find" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(clear).toHaveBeenCalledTimes(2);
  expect(close).toHaveBeenCalledTimes(2);
  expect(f.write).not.toHaveBeenCalled();
});

it("uses the same literal case-sensitive profile in the public text fallback", async () => {
  const f = await fixture();
  f.element.remove();
  const options = { caseSensitive: true, regex: false, wholeWord: false };
  expect(f.element.findNext("token [x].*", options)).toBe(true);
  expect(f.element.findPrevious("TOKEN [x].*", options)).toBe(false);
  expect(f.element.findPrevious("TOKEN [x].*", { ...options, caseSensitive: false })).toBe(true);
  expect(f.element.findNext("TOKEN [x].*", { ...options, caseSensitive: false })).toBe(true);
  expect(f.element.findNext("TOKEN [x].*")).toBe(false);
  expect(f.element.findNext("token x", options)).toBe(false);
  f.element.clearSearch();
  expect(f.write).not.toHaveBeenCalled();
});

it("localizes the labeled search and no-match state in Chinese", async () => {
  const f = await fixture();
  render(panel(f.element, vi.fn(), "zh-Hans"));
  expect(screen.getByRole("search", { name: "查找" })).toBeTruthy();
  await userEvent.type(screen.getByRole("textbox", { name: "查找终端输出" }), "missing");
  await userEvent.click(screen.getByRole("button", { name: "下一处" }));
  expect(screen.getByRole("status").textContent).toBe("保留的输出中没有匹配文字。");
  for (const label of ["区分大小写", "全词匹配", "高亮匹配项", "上一处", "下一处", "关闭查找"]) {
    const button = screen.getByRole("button", { name: label });
    expect(button.title).toBe(label);
    expect(button.textContent).toBe("");
  }
});

it("locates typed text after composition and reruns whole-word and highlighting changes locally", async () => {
  const f = await fixture();
  const next = vi.spyOn(f.element, "findNext");
  render(panel(f.element));
  const input = screen.getByRole("textbox");
  fireEvent.compositionStart(input);
  fireEvent.change(input, { target: { value: "toke" } });
  fireEvent.keyDown(input, { key: "Enter", isComposing: true });
  await new Promise((resolve) => window.setTimeout(resolve, 250));
  expect(next).not.toHaveBeenCalled();
  fireEvent.compositionEnd(input);
  await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Match selected."));
  const whole = screen.getByRole("button", { name: "Match whole word", pressed: false });
  await userEvent.click(whole);
  expect(whole.getAttribute("aria-pressed")).toBe("true");
  expect(screen.getByRole("status").textContent).toBe("No matching text in retained output.");
  await userEvent.type(input, "n");
  const highlight = screen.getByRole("button", { name: "Highlight matches", pressed: false });
  await userEvent.click(highlight);
  expect(document.activeElement).toBe(input);
  expect(next).toHaveBeenLastCalledWith("token", {
    caseSensitive: true,
    regex: false,
    wholeWord: true,
    decorations: expect.objectContaining({ matchBorder: expect.any(String) }),
  });
  expect(screen.getByRole("status").textContent).toBe("Match selected.");
  await userEvent.click(highlight);
  expect(next).toHaveBeenLastCalledWith("token", { caseSensitive: true, regex: false, wholeWord: true });
  expect(f.write).not.toHaveBeenCalled();
});

it("cancels pending search on close and does not move twice on Enter", async () => {
  const f = await fixture();
  const next = vi.spyOn(f.element, "findNext");
  render(panel(f.element));
  const input = screen.getByRole("textbox");
  fireEvent.change(input, { target: { value: "token" } });
  fireEvent.keyDown(input, { key: "Enter" });
  await new Promise((resolve) => window.setTimeout(resolve, 250));
  expect(next).toHaveBeenCalledTimes(1);
  fireEvent.change(input, { target: { value: "last" } });
  fireEvent.keyDown(input, { key: "Escape" });
  await new Promise((resolve) => window.setTimeout(resolve, 250));
  expect(next).toHaveBeenCalledTimes(1);
});

it("finds a whole literal between partial words on the same saved line, including in fallback mode", async () => {
  const element = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  document.body.append(element);
  await element.restore({
    version: 1,
    columns: 80,
    rows: 24,
    data: "tokenize token pretoken\r\nbefore [x].* after\r\nnot_token",
  });
  const options = { wholeWord: true, regex: false, caseSensitive: true };
  for (const attached of [true, false]) {
    if (!attached) element.remove();
    expect(element.findNext("token", options)).toBe(true);
    element.clearSearch();
    expect(element.findPrevious("token", options)).toBe(true);
    expect(element.findNext("[x].*", options)).toBe(true);
    expect(element.findNext("[x].+", options)).toBe(false);
    expect(element.findNext("not", options)).toBe(false);
    expect(element.findPrevious("toke", options)).toBe(false);
    expect(element.findNext("TOKEN", { ...options, caseSensitive: false })).toBe(true);
    element.clearSearch();
  }
});
