# RC6031: Improperly Controlled Modification of Object Prototype Attributes

- **Rule:** `RC6031`
- **Slug:** `prototype-pollution`
- **CWE:** CWE-1321
- **Severity:** error
- **Precision:** medium
- **Languages:** javascript, typescript

## What it reports

Recursive merge/clone or computed assignment obj[k1][k2] = v where keys
come from parsed JSON/req.body/req.query/URL without rejecting
__proto__/constructor/prototype; lodash
merge/defaultsDeep/set/zipObjectDeep with request data; Object.assign
onto shared prototypes. Checked here: javascript, typescript.

## Reported

```
for (k in src) dst[k] = merge(dst[k], src[k]);
```

## Not reported

```
for (k of Object.keys(src)) { if (k === "__proto__" || k === "constructor") continue; dst[k] = merge(dst[k], src[k]); }
```

## Suppress it

Put `rcanary: ignore RC6031` in a comment on the line, or on the line above.

