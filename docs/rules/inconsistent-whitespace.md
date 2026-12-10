# RC7704: Inappropriate Whitespace Style

- **Rule:** `RC7704`
- **Slug:** `inconsistent-whitespace`
- **CWE:** CWE-1114
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, c, cpp, java, javascript, typescript, go, bash, rust, php

## What it reports

mixed tabs and spaces for indentation within a file, trailing
whitespace, indentation width differing from the file's majority
Checked here: r, python, c, cpp, java, javascript, typescript, go,
bash, rust, php.

## Reported

```
f <- function() {
	x <- 1
    y <- 2
}
```

## Not reported

```
f <- function() {
  x <- 1
  y <- 2
}
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7704` in a comment on the line, or on the line above.

