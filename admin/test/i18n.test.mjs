import { deepEqual, equal, ok } from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { resolveLocaleFromHeader } from "../i18n/config.ts";

function flattenMessages(obj, prefix = "") {
  const entries = new Map();
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      for (const [nestedKey, nestedValue] of flattenMessages(value, path)) {
        entries.set(nestedKey, nestedValue);
      }
    } else {
      entries.set(path, value);
    }
  }
  return entries;
}

function extractIcuVariables(message) {
  const vars = new Set();

  function walk(text) {
    let i = 0;
    while (i < text.length) {
      if (text[i] === "'" && text[i + 1] === "{") {
        i += 2;
        continue;
      }
      if (text[i] !== "{") {
        i++;
        continue;
      }
      let depth = 1;
      let j = i + 1;
      while (j < text.length && depth > 0) {
        if (text[j] === "{") depth++;
        else if (text[j] === "}") depth--;
        j++;
      }
      if (depth !== 0) throw new Error(`Unbalanced braces in ICU message: ${message}`);
      const inner = text.slice(i + 1, j - 1);
      const commaIndex = inner.indexOf(",");
      if (commaIndex === -1) {
        vars.add(inner.trim());
      } else {
        vars.add(inner.slice(0, commaIndex).trim());
        const rest = inner.slice(commaIndex + 1);
        const secondComma = rest.indexOf(",");
        if (secondComma !== -1) {
          const kind = rest.slice(0, secondComma).trim();
          if (kind === "plural" || kind === "select" || kind === "selectordinal") {
            const branches = rest.slice(secondComma + 1);
            let k = 0;
            while (k < branches.length) {
              if (branches[k] === "{") {
                let branchDepth = 1;
                let m = k + 1;
                while (m < branches.length && branchDepth > 0) {
                  if (branches[m] === "{") branchDepth++;
                  else if (branches[m] === "}") branchDepth--;
                  m++;
                }
                walk(branches.slice(k + 1, m - 1));
                k = m;
              } else {
                k++;
              }
            }
          }
        }
      }
      i = j;
    }
  }

  walk(message);
  return [...vars].sort();
}

test("resolveLocaleFromHeader picks best supported locale and falls back to en", () => {
  equal(resolveLocaleFromHeader(undefined), "en");
  equal(resolveLocaleFromHeader(null), "en");
  equal(resolveLocaleFromHeader(""), "en");
  equal(resolveLocaleFromHeader("de-DE,de;q=0.9,en;q=0.8"), "de");
  equal(resolveLocaleFromHeader("en-US,en;q=0.9,de;q=0.8"), "en");
  equal(resolveLocaleFromHeader("fr-FR,de-AT;q=0.7"), "de");
  equal(resolveLocaleFromHeader("fr-FR,es;q=0.9"), "en");
  equal(resolveLocaleFromHeader("de;q=0,en;q=0.5"), "en");
  equal(resolveLocaleFromHeader("de;q=0"), "en");
  equal(resolveLocaleFromHeader("*"), "en");
  equal(resolveLocaleFromHeader("*,de;q=0.8"), "de");
  equal(resolveLocaleFromHeader("de;q=invalid,en;q=0.5"), "en");
  equal(resolveLocaleFromHeader("de;q=1.5,en;q=0.5"), "en");
  equal(resolveLocaleFromHeader(";; ,  , de-CH ; q=0.6"), "de");
});

test("en.json and de.json have identical keys, non-empty strings, and matching ICU variables", () => {
  const en = JSON.parse(readFileSync(new URL("../messages/en.json", import.meta.url), "utf8"));
  const de = JSON.parse(readFileSync(new URL("../messages/de.json", import.meta.url), "utf8"));

  const enEntries = flattenMessages(en);
  const deEntries = flattenMessages(de);

  deepEqual([...enEntries.keys()].sort(), [...deEntries.keys()].sort());

  for (const [key, enValue] of enEntries) {
    const deValue = deEntries.get(key);
    equal(typeof enValue, "string", `en key ${key} must be a string`);
    equal(typeof deValue, "string", `de key ${key} must be a string`);
    ok(enValue.trim().length > 0, `en key ${key} must be non-empty`);
    ok(deValue.trim().length > 0, `de key ${key} must be non-empty`);
    deepEqual(
      extractIcuVariables(enValue),
      extractIcuVariables(deValue),
      `ICU placeholders mismatch for key ${key}`,
    );
  }
});
