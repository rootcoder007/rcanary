# RC6812: Parent Class with a Virtual Destructor and a Child Class without a Virtual Destructor

- **Rule:** `RC6812`
- **Slug:** `destructor-not-virtual`
- **CWE:** CWE-1045, CWE-1079, CWE-1087
- **Severity:** note
- **Precision:** high
- **Languages:** cpp

## What it reports

class derived from a base with a virtual destructor declares its
destructor without virtual/override; base with virtual functions but
non-virtual public destructor Checked here: cpp.

## Reported

```
struct Shape { virtual double area(); ~Shape(); };
```

## Not reported

```
struct Shape { virtual double area(); virtual ~Shape(); };
```

## Suppress it

Put `rkanary: ignore RC6812` in a comment on the line, or on the line above.

