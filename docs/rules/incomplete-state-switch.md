# RC5055: Incomplete Internal State Distinction

- **Rule:** `RC5055`
- **Slug:** `incomplete-state-switch`
- **CWE:** CWE-372
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

Incomplete state distinction in dispatch: switch on an enum/state
variable missing cases and with no default (C/C++/Java/C#/Go; Rust `_
=>` wildcard hiding new states is a note); R switch(state, a = ..., b
= ...) with no unnamed default whose value is used (returns invisible
NULL for unknown states); if/else-if chains on a state variable ending
without else Checked here: r.

## Reported

```
action <- switch(state, open = run(), closed = stop("closed")); action$ok
```

## Not reported

```
action <- switch(state, open = run(), closed = stop("closed"), stop("unknown state: ", state))
```

## Suppress it

Put `rcanary: ignore RC5055` in a comment on the line, or on the line above.

