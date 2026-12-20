// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import { PreviewText } from "../src/preview-text";

afterEach(cleanup);

function show(text: string) {
  render(
    <I18nProvider locale="en">
      <div role="dialog">
        <PreviewText text={text} />
      </div>
    </I18nProvider>,
  );
  return screen.getByLabelText("Remote file text");
}

it("finds literal text across page boundaries, wraps both ways and keeps markup inert", async () => {
  const user = userEvent.setup();
  const source = "<img>\r\n" + "x\n".repeat(399) + "<img>";
  const content = show(source);
  expect(content.children.length).toBe(400);
  expect(content.querySelector("img")).toBeNull();
  fireEvent.keyDown(content, { key: "f", ctrlKey: true });
  const field = screen.getByRole("searchbox");
  expect(document.activeElement).toBe(field);
  await user.type(field, "<img>");
  expect(screen.getByText("1 / 2")).toBeTruthy();
  await user.keyboard("{Enter}");
  expect(content.querySelector("mark")?.closest("[data-line]")?.getAttribute("data-line")).toBe("401");
  expect(content.textContent).toBe("<img>");
  await user.keyboard("{Shift>}{Enter}{/Shift}");
  expect(content.textContent).toBe(source.slice(0, -5));
  await user.click(screen.getByRole("button", { name: "Previous" }));
  expect(screen.getByText("2 / 2")).toBeTruthy();
  fireEvent.change(field, { target: { value: "absent" } });
  expect(screen.getByText("No matches")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Next" })).toHaveProperty("disabled", true);
});

it("bounds the DOM for a maximum-sized file and validates jumps before moving", async () => {
  const user = userEvent.setup();
  const content = show("\n".repeat(262144));
  expect(content.children.length).toBe(400);
  fireEvent.keyDown(content, { key: "g", metaKey: true });
  const field = screen.getByRole("textbox", { name: "Go to line" });
  expect(document.activeElement).toBe(field);
  await user.type(field, "262145{Enter}");
  expect(screen.getByRole("alert").textContent).toContain("262144");
  await user.clear(field);
  await user.type(field, "262144{Enter}");
  expect(content.querySelector('[data-line="262144"]')).toBeTruthy();
  expect(screen.getByRole("button", { name: "Next lines" })).toHaveProperty("disabled", true);
  await user.click(screen.getByRole("button", { name: "Previous lines" }));
  expect(content.querySelector('[data-line="262144"]')).toBeNull();
  const wrap = screen.getByRole("button", { name: "Wrap lines" });
  await user.click(wrap);
  expect(wrap.getAttribute("aria-pressed")).toBe("true");
});

it("changes JSON whitespace without rounding, interpreting links or losing repeated keys", async () => {
  const source = '{"a":999999999999999999,"a":"<a> x </a>","b":[1e999,{}]}';
  const content = show(source);
  const button = screen.getByRole("button", { name: "Format JSON for viewing" });
  fireEvent.click(button);
  expect(content.textContent).toBe(
    '{\n  "a": 999999999999999999,\n  "a": "<a> x </a>",\n  "b": [\n    1e999,\n    {}\n  ]\n}',
  );
  expect(content.querySelector("a")).toBeNull();
  fireEvent.click(button);
  expect(content.textContent).toBe(source);
});

it.each(["{malformed}", "[".repeat(65) + "]".repeat(65)])("leaves unsupported JSON unchanged", (source) => {
  expect(show(source).textContent).toBe(source);
  expect(screen.queryByRole("button", { name: "Format JSON for viewing" })).toBeNull();
});
