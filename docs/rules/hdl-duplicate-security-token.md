# RC8022: Generation of Incorrect Security Tokens

- **Rule:** `RC8022`
- **Slug:** `hdl-duplicate-security-token`
- **CWE:** CWE-1270
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Security token / SAI / agent-ID constants (localparam or assign of
*_sai|*_token|*_agent_id) where two distinct agents receive the same
literal value, or a token derived from a software-writable register.
Checked here: verilog.

## Reported

```
localparam CPU_SAI = 4'h1; localparam DMA_SAI = 4'h1;
```

## Not reported

```
localparam CPU_SAI = 4'h1; localparam DMA_SAI = 4'h2;
```

## Suppress it

Put `rcanary: ignore RC8022` in a comment on the line, or on the line above.

