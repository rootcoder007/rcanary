# RC6445: Improper Verification of Intent by Broadcast Receiver

- **Rule:** `RC6445`
- **Slug:** `receiver-action-unchecked`
- **CWE:** CWE-925
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, kotlin

## What it reports

BroadcastReceiver.onReceive that acts on the intent without comparing
intent.getAction() to the expected action; manifest receiver for
protected system actions with exported=true and no permission Checked
here: java, kotlin.

## Reported

```
public void onReceive(Context c, Intent i) { reset(); }
```

## Not reported

```
public void onReceive(Context c, Intent i) { if (ACTION_RESET.equals(i.getAction())) reset(); }
```

## Suppress it

Put `rkanary: ignore RC6445` in a comment on the line, or on the line above.

