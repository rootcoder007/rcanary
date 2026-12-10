# RC8043: Missing Support for Security Features in On-chip Fabrics or Buses

- **Rule:** `RC8043`
- **Slug:** `hdl-bus-prot-tied-constant`
- **CWE:** CWE-1318
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Bus interfaces (AXI AxPROT, AHB HPROT, TileLink user/source) whose
security/privilege fields are tied to constants, left unconnected, or
absent from the interconnect parameters. Checked here: verilog.

## Reported

```
assign s_axi_arprot = 3'b010;
```

## Not reported

```
assign s_axi_arprot = cpu_arprot;
```

## Suppress it

Put `rcanary: ignore RC8043` in a comment on the line, or on the line above.

