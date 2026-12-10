# RC4100: Duplicate Key in Associative List (Alist)

- **Rule:** `RC4100`
- **Slug:** `duplicate-list-names`
- **CWE:** CWE-462, CWE-694
- **Severity:** note
- **Precision:** high
- **Languages:** r

## What it reports

R: call to
list()/c()/data.frame()/setNames()/structure()/list2env()/httr query=
list or JSON body list with two literal argument names that are
identical; C++: std::map/unordered_map brace initializer with
duplicate literal keys Checked here: r.

## Reported

```
body <- list(user = id, role = "viewer", role = r)
```

## Not reported

```
body <- list(user = id, role = r)
```

## Suppress it

Put `rcanary: ignore RC4100` in a comment on the line, or on the line above.

