# RC1016: Request data controls a regular expression

- **Rule:** `RC1016`
- **Slug:** `redos`
- **CWE:** CWE-1333
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

The pattern passed to grepl(), gsub() or stringr comes from request
data, so a crafted pattern can backtrack catastrophically.

## Reported

```
server <- function(input, output) grepl(input$re, x)
```

## Not reported

```
server <- function(input, output) grepl("^[a-z]+$", input$x)
```

## Suppress it

Put `rkanary: ignore RC1016` in a comment on the line, or on the line above.

