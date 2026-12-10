# RC5171: Exposure of Sensitive Information in Shared Microarchitectural Structures during Transient Execution

- **Rule:** `RC5171`
- **Slug:** `spectre-v1-gadget`
- **CWE:** CWE-1421
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Spectre v1 gadget: comparison of untrusted index against a bound, then
a[i] load in the guarded block whose value is used as (part of) a
second array index, with no lfence/array_index_nospec/speculation
barrier. Checked here: c, cpp.

## Reported

```
if (i < n) y = t[a[i] * 64];
```

## Not reported

```
if (i < n) { i = array_index_nospec(i, n); y = t[a[i] * 64]; }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5171` in a comment on the line, or on the line above.

