# RC4113: Embedded Malicious Code

- **Rule:** `RC4113`
- **Slug:** `obfuscated-code-execution`
- **CWE:** CWE-506
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Aggregate of obfuscated-code-execution
(eval/parse/source/system/exec/Function on data decoded from a literal
via base64 (jsonlite::base64_dec, openssl::base64_decode, base64enc),
rawToChar(as.raw(...)), memDecompress, intToUtf8, chartr,
rev(strsplit)), install-hook execution
(.onLoad/.onAttach/configure/package.json preinstall|postinstall
running network or system calls), backdoor-compare (CWE-510),
time-bomb (CWE-511), sensitive-data-exfiltration (CWE-512),
self-propagation (CWE-509). Checked here: r, python, javascript,
typescript.

## Reported

```
eval(parse(text = rawToChar(jsonlite::base64_dec("c3lzdGVt"))))
```

## Not reported

```
eval(quote(1 + 1))
```

## Suppress it

Put `rcanary: ignore RC4113` in a comment on the line, or on the line above.

