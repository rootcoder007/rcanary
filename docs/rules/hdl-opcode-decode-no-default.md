# RC8027: Sequence of Processor Instructions Leads to Unexpected Behavior

- **Rule:** `RC8027`
- **Slug:** `hdl-opcode-decode-no-default`
- **CWE:** CWE-1281
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Instruction decoder case statement on opcode/funct fields without a
default branch raising illegal-instruction, or default that assigns no
exception. Checked here: verilog.

## Reported

```
case (opcode) 7'h33: alu = 1; 7'h13: alu = 2; endcase
```

## Not reported

```
case (opcode) 7'h33: alu = 1; 7'h13: alu = 2; default: illegal_insn = 1'b1; endcase
```

## Suppress it

Put `rcanary: ignore RC8027` in a comment on the line, or on the line above.

