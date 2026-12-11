# RC4023: Improper Neutralization of Multiple Leading Special Elements

- **Rule:** `RC4023`
- **Slug:** `single-strip-leading`
- **CWE:** CWE-161
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

A single-occurrence strip of a leading special element on tainted data
before a path/command sink: R sub("^/", ...) or sub("^\\.\\./", ...);
Python s.replace("../", "", 1)/removeprefix; JS s.replace("/", "")
with a string (first only); repeated leaders survive Checked here: r,
python, javascript, typescript.

## Reported

```
f <- sub("^/", "", input$f)
```

## Not reported

```
f <- sub("^/+", "", input$f)
```

## Suppress it

Put `rkanary: ignore RC4023` in a comment on the line, or on the line above.

