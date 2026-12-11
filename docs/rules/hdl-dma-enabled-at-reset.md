# RC8051: DMA Device Enabled Too Early in Boot Phase

- **Rule:** `RC8051`
- **Slug:** `hdl-dma-enabled-at-reset`
- **CWE:** CWE-1190
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Reset branch of a clocked process assigns a DMA/bus-master enable
(*dma*_en, *bm_en*, *busmaster*, *dma_enable*) to 1, or the enable is
not gated by a boot-stage/IOMMU-ready signal (*boot_done*, *iommu_en*,
*acl_locked*). Checked here: verilog.

## Reported

```
if (!rst_n) dma_en <= 1'b1;
```

## Not reported

```
if (!rst_n) dma_en <= 1'b0;
```

## Suppress it

Put `rkanary: ignore RC8051` in a comment on the line, or on the line above.

