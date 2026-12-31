import { describe, expect, it } from "vitest";
import { visibleText } from "./visibleText";

const hidden = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;

describe("visibleText", () => {
  it("leaves ordinary text of any language alone", () => {
    for (const s of ["GET /api/orders/{id}", "Đơn hàng của khách", "注文 #12", "שלום", "a < b & \"c\"", "🙂"]) expect(visibleText(s)).toBe(s);
  });

  it("writes out controls, bidi and invisible characters", () => {
    expect(visibleText("a\u202egnp.exe")).toBe("a⟨U+202E⟩gnp.exe");
    expect(visibleText("\u001b[31mred")).toBe("⟨U+001B⟩[31mred");
    expect(visibleText("zero\u200bwidth\ufeff")).toBe("zero⟨U+200B⟩width⟨U+FEFF⟩");
    expect(visibleText("tag\u{e0041}")).toBe("tag⟨U+E0041⟩");
    expect(visibleText("lone\ud800")).toBe("lone⟨U+D800⟩");
  });

  it("keeps line breaks and tabs only in a block; a lone CR could overwrite a line", () => {
    expect(visibleText("a\r\nb\tc", { multiline: true })).toBe("a\nb\tc");
    expect(visibleText("safe\revil", { multiline: true })).toBe("safe⟨U+000D⟩evil");
    expect(visibleText("a: 1\nX-Forged: 2")).toBe("a: 1⟨U+000A⟩X-Forged: 2");
  });

  it("no hidden character survives, whatever the code point", () => {
    for (let cp = 0; cp <= 0xffff; cp++) {
      const out = visibleText(String.fromCharCode(cp));
      if (hidden.test(out)) throw new Error(`U+${cp.toString(16)} got through`);
    }
  });

  it("caps the length, says so, and doesn't cut a surrogate pair", () => {
    const out = visibleText("x".repeat(5_000_000), { max: 10 });
    expect(out).toBe(`${"x".repeat(10)}… (4,999,990 more characters)`);
    expect(visibleText("ab🙂cd", { max: 3 })).toBe("ab… (4 more characters)");
  });

  it("anything but a string is nothing", () => {
    for (const v of [null, undefined, 7, {}, ["<b>"], { toString: () => "x" }]) expect(visibleText(v)).toBe("");
  });
});
