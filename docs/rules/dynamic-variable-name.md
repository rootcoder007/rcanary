# RC6827: Dynamic Variable Evaluation

- **Rule:** `RC6827`
- **Slug:** `dynamic-variable-name`
- **CWE:** CWE-627
- **Severity:** error
- **Precision:** medium
- **Languages:** r, php, perl

## What it reports

PHP variable variables $$x / ${$expr} where expr is tainted; Perl
symbolic refs ${$name}/&$name without use strict 'refs'; R:
assign()/get()/exists() with name argument tainted (shiny input$,
commandArgs, request data). Checked here: r, php, perl.

## Reported

```
$name = $_GET["v"]; echo $$name;
```

## Not reported

```
$allowed = ["a" => $a]; echo $allowed[$_GET["v"]] ?? "";
```

## Suppress it

Put `rkanary: ignore RC6827` in a comment on the line, or on the line above.

