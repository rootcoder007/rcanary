# RC7702: Incomplete Design Documentation

- **Rule:** `RC7702`
- **Slug:** `incomplete-design-doc`
- **CWE:** CWE-1110
- **Severity:** note
- **Precision:** low
- **Languages:** markdown

## What it reports

design document exists but lacks sections on control flow, data flow,
initialization, component relationships (heading keyword match)
Checked here: markdown.

## Reported

```
# Architecture

Components: parser, engine, report.
```

## Not reported

```
# Architecture

## Data flow
Files go to the parser, then the engine.

## Control flow
The CLI drives one scan.

## Initialization
Rules load once.
```

## Suppress it

Put `rcanary: ignore RC7702` in a comment on the line, or on the line above.

