# RC5067: Unprotected Windows Messaging Channel

- **Rule:** `RC5067`
- **Slug:** `unprotected-window-messages`
- **CWE:** CWE-422
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Privileged Win32 message handling without source checks:
ChangeWindowMessageFilter/ChangeWindowMessageFilterEx with
MSGFLT_ADD/MSGFLT_ALLOW (opening UIPI) in a binary whose manifest
requests requireAdministrator or uiAccess="true"; WndProc handling
WM_COPYDATA/WM_TIMER/registered messages that acts on lParam data
without GetWindowThreadProcessId/sender validation Checked here: c,
cpp.

## Reported

```
ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, NULL);
```

## Not reported

```
Use a named pipe or RPC with an ACL for elevated IPC instead of window messages
```

## Suppress it

Put `rcanary: ignore RC5067` in a comment on the line, or on the line above.

