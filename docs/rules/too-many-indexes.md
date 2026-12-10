# RC6820: Large Data Table with Excessive Number of Indices

- **Rule:** `RC6820`
- **Slug:** `too-many-indexes`
- **CWE:** CWE-1089
- **Severity:** note
- **Precision:** medium
- **Languages:** sql

## What it reports

count CREATE INDEX statements per table across schema/migration files;
flag > 10 Checked here: sql.

## Reported

```
CREATE INDEX i1 ON orders(a);
CREATE INDEX i2 ON orders(b);
CREATE INDEX i3 ON orders(c);
CREATE INDEX i4 ON orders(d);
CREATE INDEX i5 ON orders(e);
CREATE INDEX i6 ON orders(f);
CREATE INDEX i7 ON orders(g);
CREATE INDEX i8 ON orders(h);
CREATE INDEX i9 ON orders(i);
CREATE INDEX i10 ON orders(j);
CREATE INDEX i11 ON orders(k);
```

## Not reported

```
CREATE INDEX i1 ON orders(a);
CREATE INDEX i2 ON orders(b);
```

## Suppress it

Put `rcanary: ignore RC6820` in a comment on the line, or on the line above.

