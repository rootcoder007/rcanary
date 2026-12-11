# RC6807: Unsafe ActiveX Control Marked Safe For Scripting

- **Rule:** `RC6807`
- **Slug:** `activex-safe-for-scripting`
- **CWE:** CWE-623
- **Severity:** error
- **Precision:** high
- **Languages:** text, ini, xml

## What it reports

registry scripts registering Implemented Categories
CATID_SafeForScripting {7DD95801-9882-11CF-9FA9-00AA006C42C4} or
CATID_SafeForInitializing {7DD95802-...};
IObjectSafety::GetInterfaceSafetyOptions/SetInterfaceSafetyOptions
returning INTERFACESAFE_FOR_UNTRUSTED_CALLER|DATA Checked here: text,
ini, xml.

## Reported

```
ForceRemove {7DD95801-9882-11CF-9FA9-00AA006C42C4}
```

## Not reported

```
ForceRemove {00000000-0000-0000-0000-000000000000}
```

## Suppress it

Put `rkanary: ignore RC6807` in a comment on the line, or on the line above.

