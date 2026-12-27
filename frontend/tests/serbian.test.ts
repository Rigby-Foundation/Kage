import { expect, test } from "bun:test";
import { translate } from "../src/lib/i18n";
import en from "../src/locales/en";
import sr from "../src/locales/sr";

test("Serbian messages preserve all substitutions, including each plural form", () => {
  const slots = (text: string) => (text.match(/\{\w+\}/g) ?? []).sort();
  for (const key of Object.keys(en) as (keyof typeof en)[]) {
    const source = en[key];
    const message = sr[key];
    if (typeof source === "string") {
      expect(typeof message, key).toBe("string");
      expect(slots(String(message)), key).toEqual(slots(source));
    } else {
      if (typeof message === "string") throw new Error(`Missing plurals: ${key}`);
      for (const form of [message.one, message.few, message.other]) {
        expect(form, key).toBeTruthy();
        expect(slots(form!), key).toEqual(slots(source.other));
      }
    }
  }
});

test("Serbian plural selection handles teens and compound numbers", () => {
  const summary = (count: number) => translate("sr", "connections.summary", { count, up: "1", down: "2" });
  expect(summary(11)).toBe("11 отворених · ↑ 1 ↓ 2");
  expect(summary(21)).toBe("21 отворена · ↑ 1 ↓ 2");
  expect(summary(22)).toBe("22 отворене · ↑ 1 ↓ 2");
});
