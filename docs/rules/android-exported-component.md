# RC7038: Improper Export of Android Application Components

- **Rule:** `RC7038`
- **Slug:** `android-exported-component`
- **CWE:** CWE-926
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

activity/service/receiver/provider with android:exported="true" (or
intent-filter without exported on targetSdk < 31) and no
android:permission; provider without readPermission/writePermission
Checked here: xml.

## Reported

```
<manifest><application><service android:name=".Sync" android:exported="true"/></application></manifest>
```

## Not reported

```
<manifest><application><service android:name=".Sync" android:exported="false"/></application></manifest>
```

## Suppress it

Put `rkanary: ignore RC7038` in a comment on the line, or on the line above.

