# RC7037: Inclusion of Web Functionality from an Untrusted Source

- **Rule:** `RC7037`
- **Slug:** `external-script-no-sri`
- **CWE:** CWE-830
- **Severity:** warning
- **Precision:** high
- **Languages:** html, r

## What it reports

<script src> / <link rel=stylesheet> / tags$script(src=) /
htmlDependency(src=c(href=)) loading from a third-party origin without
integrity= (SRI) or over http:// Checked here: html, r.

## Reported

```
<script src="https://cdn.example.com/lib.js"></script>
```

## Not reported

```
<script src="https://cdn.example.com/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>
```

## Suppress it

Put `rcanary: ignore RC7037` in a comment on the line, or on the line above.

