# RC8042: Improper Access Control in Fabric Bridge

- **Rule:** `RC8042`
- **Slug:** `hdl-bridge-drops-security-attr`
- **CWE:** CWE-1311, CWE-1317
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Bridge module (name matches bridge|*2*|xbar) whose outgoing security
attribute (prot|sai|user) is tied to a constant or not driven from the
incoming attribute, or with no access check on forwarded transactions.
Checked here: verilog.

## Reported

```
assign m_axi_awprot = 3'b000;
```

## Not reported

```
assign m_axi_awprot = s_ahb_hprot_to_axi;
```

## Suppress it

Put `rcanary: ignore RC8042` in a comment on the line, or on the line above.

