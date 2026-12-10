# RC8079: Improper Management of Sensitive Trace Data

- **Rule:** `RC8079`
- **Slug:** `hdl-trace-ungated`
- **CWE:** CWE-1323
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Trace buffer/port outputs (*trace*, *etm*, *itm*, *tpiu*) not gated by
a debug-authorisation or secure-state signal, or trace captured while
core is in secure mode. Checked here: verilog.

## Reported

```
assign trace_o = trace_q;
```

## Not reported

```
assign trace_o = dbg_auth ? trace_q : '0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8079` in a comment on the line, or on the line above.

