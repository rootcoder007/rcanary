# RC8038: Missing Protection for Mirrored Regions in On-Chip Fabric Firewall

- **Rule:** `RC8038`
- **Slug:** `hdl-firewall-partial-address`
- **CWE:** CWE-1312
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Firewall/protection comparator that compares fewer address bits than
the decoder uses (addr[N:0] with N < ADDR_WIDTH-1 in the protection
check), allowing aliases (mirrors) of the protected region. Checked
here: verilog.

## Reported

```
assign hit = (addr[15:12] == PROT_BASE);
```

## Not reported

```
assign hit = (addr[31:12] == PROT_BASE[31:12]);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8038` in a comment on the line, or on the line above.

