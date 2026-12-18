// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Frame } from "../src/frame";
import { I18nProvider } from "../src/i18n";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("offers all tabs only during overflow, including sessions with identical names", async () => {
  let measure: () => void;
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(private callback: () => void) {}
      observe(element: Element) {
        if (element.getAttribute("role") === "tablist") measure = this.callback;
      }
      disconnect() {}
    },
  );
  const user = userEvent.setup();
  const onTab = vi.fn();
  render(
    <I18nProvider locale="en">
      <Frame
        platform="windows"
        active="hosts"
        onTab={onTab}
        settingsActive={false}
        onSettings={vi.fn()}
        tabs={[
          { id: "hosts", label: "Hosts" },
          { id: "one", label: "prod" },
          { id: "two", label: "prod" },
        ]}
      >
        <main />
      </Frame>
    </I18nProvider>,
  );
  const list = screen.getByRole("tablist");
  const strip = list.parentElement!;
  const space = strip.parentElement!;
  let width = 350;
  Object.defineProperty(space, "clientWidth", { get: () => width });
  Object.defineProperty(list, "offsetWidth", { value: 350 });
  const measureFrame = () => act(() => measure());
  measureFrame();
  expect(screen.queryByRole("combobox")).toBeNull();
  width = 349;
  measureFrame();
  fireEvent.wheel(strip, { deltaY: 90 });
  fireEvent.wheel(strip, { deltaY: 55, ctrlKey: true });
  fireEvent.wheel(strip, { deltaX: 15, deltaY: 10 });
  expect(strip.scrollLeft).toBe(90);
  const picker = screen.getByRole("combobox", { name: "Open tabs" });
  picker.focus();
  await user.keyboard("{Enter}{End}{Enter}");
  expect(onTab).toHaveBeenCalledWith("two");
  width = 350;
  measureFrame();
  expect(screen.queryByRole("combobox")).toBeNull();
});
