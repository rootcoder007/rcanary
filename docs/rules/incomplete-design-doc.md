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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7702` in a comment on the line, or on the line above.

