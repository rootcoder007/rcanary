# RC4182: Only Filtering One Instance of a Special Element

- **Rule:** `RC4182`
- **Slug:** `single-replace-sanitizer`
- **CWE:** CWE-793
- **Severity:** warning
- **Precision:** high
- **Languages:** python, javascript, typescript, r

## What it reports

sanitizer replaces only the first match: R
sub()/str_replace()/str_remove() (not gsub/_all), Python
str.replace(a, b, 1) or re.sub(count=1), JS String.replace with a
string or non-/g regex, applied to tainted input Checked here: python,
javascript, typescript, r.

## Reported

```
s.replace("<", "&lt;")
```

## Not reported

```
s.replaceAll("<", "&lt;")
```

## Suppress it

Put `rcanary: ignore RC4182` in a comment on the line, or on the line above.

