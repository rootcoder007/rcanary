# RC6030: Incorrectly Specified Destination in a Communication Channel

- **Rule:** `RC6030`
- **Slug:** `postmessage-wildcard-target`
- **CWE:** CWE-941
- **Severity:** warning
- **Precision:** high
- **Languages:** javascript, typescript

## What it reports

postMessage(data, "*"); destination host/port of
socketConnection()/connect()/sendto taken from tainted data without
allowlist Checked here: javascript, typescript.

## Reported

```
parent.postMessage(token, "*")
```

## Not reported

```
parent.postMessage(token, "https://app.example.org")
```

## Suppress it

Put `rcanary: ignore RC6030` in a comment on the line, or on the line above.

