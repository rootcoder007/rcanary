# RC4219: Invokable Control Element with Signature Containing an Excessive Number of Parameters

- **Rule:** `RC4219`
- **Slug:** `too-many-params`
- **CWE:** CWE-1064
- **Severity:** note
- **Precision:** high
- **Languages:** r, python, c, cpp, java, javascript, typescript, go

## What it reports

function signature with more than 7 parameters (R: excluding `...`)
Checked here: r, python, c, cpp, java, javascript, typescript, go.

## Reported

```
f <- function(a, b, c, d, e, g, h, i, j) NULL
```

## Not reported

```
f <- function(a, b, opts = list()) NULL
```

## Suppress it

Put `rcanary: ignore RC4219` in a comment on the line, or on the line above.

