# RC6446: Use of Implicit Intent for Sensitive Communication

- **Rule:** `RC6446`
- **Slug:** `implicit-intent-sensitive`
- **CWE:** CWE-927
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, kotlin

## What it reports

Intent created with an action only (no
setComponent/setPackage/setClass) carrying putExtra with sensitive key
names and passed to sendBroadcast/startActivity/startService;
sendBroadcast without receiverPermission Checked here: java, kotlin.

## Reported

```
Intent i = new Intent("com.x.TOKEN"); i.putExtra("token", t); sendBroadcast(i);
```

## Not reported

```
Intent i = new Intent("com.x.TOKEN"); i.setPackage("com.x.app"); i.putExtra("token", t); sendBroadcast(i, "com.x.permission.TOKEN");
```

## Suppress it

Put `rcanary: ignore RC6446` in a comment on the line, or on the line above.

