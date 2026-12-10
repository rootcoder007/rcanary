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

## Suppress it

Put `rcanary: ignore RC7704` in a comment on the line, or on the line above.

