# RC8069: Product Released in Non-Release Configuration

- **Rule:** `RC8069`
- **Slug:** `non-release-config`
- **CWE:** CWE-1269
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog, yaml, dockerfile

## What it reports

HDL: `define DEBUG/SIM/TEST/FPGA_DEBUG active in synthesis filelists,
parameter DEBUG=1 on top module, debug ports tied open; build:
CMAKE_BUILD_TYPE=Debug or -O0 -g without NDEBUG in release
workflows/Dockerfiles; R: DESCRIPTION/Makevars -DDEBUG. Checked here:
verilog, yaml, dockerfile.

## Reported

```
`define DEBUG_UNLOCK 1
```

## Not reported

```
`define CLK_DIV 4
```

## Suppress it

Put `rkanary: ignore RC8069` in a comment on the line, or on the line above.

