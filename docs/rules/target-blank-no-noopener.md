# RC7040: Use of Web Link to Untrusted Target with window.opener Access

- **Rule:** `RC7040`
- **Slug:** `target-blank-no-noopener`
- **CWE:** CWE-1022
- **Severity:** note
- **Precision:** high
- **Languages:** html, r, javascript, typescript

## What it reports

<a target="_blank"> or tags$a(target="_blank") to an external href
without rel="noopener"/"noreferrer"; window.open(url) without noopener
feature Checked here: html, r, javascript, typescript.

## Reported

```
<a href="https://example.org" target="_blank">docs</a>
```

## Not reported

```
<a href="https://example.org" target="_blank" rel="noopener noreferrer">docs</a>
```

## Suppress it

Put `rkanary: ignore RC7040` in a comment on the line, or on the line above.

