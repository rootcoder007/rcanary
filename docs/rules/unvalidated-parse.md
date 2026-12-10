# RC4245: Improper Validation of Syntactic Correctness of Input

- **Rule:** `RC4245`
- **Slug:** `unvalidated-parse`
- **CWE:** CWE-1286
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

Taint: untrusted string parsed (as.numeric, as.integer, as.Date,
jsonlite::fromJSON, xml2::read_xml, yaml::yaml.load, parse_json,
JSON.parse, int()) and the result used in a sink or branch with no
NA/is.na/tryCatch/try/exception check. Checked here: r, python,
javascript, typescript.

## Reported

```
n <- as.integer(req$args$n); x[seq_len(n)]
```

## Not reported

```
n <- as.integer(req$args$n); if (is.na(n) || n < 0) stop("n"); x[seq_len(n)]
```

## Suppress it

Put `rcanary: ignore RC4245` in a comment on the line, or on the line above.

