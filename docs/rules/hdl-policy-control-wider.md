# RC8021: Policy Privileges are not Assigned Consistently Between Control and Data Agents

- **Rule:** `RC8021`
- **Slug:** `hdl-policy-control-wider`
- **CWE:** CWE-1268
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Per-resource policy parameters/registers (*_RD_POLICY, *_WR_POLICY,
*_CP_POLICY or similar triplets): flag when the control-policy mask
grants agents not present in the write-policy mask, or control policy
reset to all ones. Checked here: verilog.

## Reported

```
localparam CP_POLICY = 32'hFFFF_FFFF;
```

## Not reported

```
localparam CP_POLICY = 32'h0000_0001;
```

## Suppress it

Put `rkanary: ignore RC8021` in a comment on the line, or on the line above.

