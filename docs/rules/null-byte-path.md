# RC6826: Null Byte Interaction Error (Poison Null Byte)

- **Rule:** `RC6826`
- **Slug:** `null-byte-path`
- **CWE:** CWE-626
- **Severity:** warning
- **Precision:** low
- **Languages:** php

## What it reports

Taint: request data reaching file/path sinks (fopen, file_get_contents,
include, Perl open) without a NUL check (strpos(..., "\0")/
preg_match('/\x00/')); C/JNI: strlen-terminated path built from a
length-counted buffer (Rf_translateChar/JNI GetStringUTFChars then
extension check). Checked here: php.

## Reported

```
fopen($_GET["f"] . ".txt", "r");
```

## Not reported

```
$f = basename($_GET["f"]); if (strpos($f, "\0") !== false) exit; fopen("data/" . $f . ".txt", "r");
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6826` in a comment on the line, or on the line above.

