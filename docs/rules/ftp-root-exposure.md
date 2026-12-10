# RC7012: Storage of File With Sensitive Data Under FTP Root

- **Rule:** `RC7012`
- **Slug:** `ftp-root-exposure`
- **CWE:** CWE-220
- **Severity:** warning
- **Precision:** medium
- **Languages:** ini, text, nginx

## What it reports

vsftpd.conf anonymous_enable=YES with anon_upload_enable=YES or
write_enable=YES, or anon_root/local_root set; ProFTPD <Anonymous>
block with <Limit WRITE> AllowAll; code or scripts writing files under
/srv/ftp, /var/ftp, ~ftp or a pub/ directory named in such a config
Checked here: ini, text, nginx.

## Reported

```
anonymous_enable=YES
```

## Not reported

```
anonymous_enable=NO
```

## Suppress it

Put `rcanary: ignore RC7012` in a comment on the line, or on the line above.

