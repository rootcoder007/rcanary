# RC4604: Improper Neutralization of Special Elements used in an LDAP Query

- **Rule:** `RC4604`
- **Slug:** `ldap-injection`
- **CWE:** CWE-90
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, r, python

## What it reports

C: ldap_search_s/ldap_search_ext_s/ldap_search_st filter argument (4th)
non-literal; R: taint -> curl::curl_fetch_*/httr::GET URL starting
'ldap://' or 'ldaps://' with tainted query part Checked here: c, cpp,
r, python.

## Reported

```
ldap_search_ext_s(ld, base, LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL, NULL, NULL, 0, &res);
```

## Not reported

```
ldap_search_ext_s(ld, base, LDAP_SCOPE_SUBTREE, "(uid=alice)", NULL, 0, NULL, NULL, NULL, 0, &res);
```

## Suppress it

Put `rcanary: ignore RC4604` in a comment on the line, or on the line above.

