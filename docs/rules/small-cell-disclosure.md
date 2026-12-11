# RC4044: Exposure of Sensitive Information Through Data Queries

- **Rule:** `RC4044`
- **Slug:** `small-cell-disclosure`
- **CWE:** CWE-202
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Aggregate counts/tables written out or served without a small-cell
threshold: dplyr count()/group_by()+summarise(n()), table(), SQL GROUP
BY ... COUNT(*), pandas groupby().size() whose result reaches
write.csv/saveRDS/a response with no filter(n >= k)/HAVING COUNT(*) >=
k/suppression step Checked here: r, python.

## Reported

```
write.csv(count(df, area, offence), "public.csv")
```

## Not reported

```
write.csv(dplyr::filter(count(df, area, offence), n >= 10), "public.csv")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4044` in a comment on the line, or on the line above.

