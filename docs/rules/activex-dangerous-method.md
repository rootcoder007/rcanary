# RC6805: Exposed Unsafe ActiveX Method

- **Rule:** `RC6805`
- **Slug:** `activex-dangerous-method`
- **CWE:** CWE-618
- **Severity:** error
- **Precision:** low
- **Languages:** cpp

## What it reports

COM class exposed via IDispatch/dual interface in .idl (dispinterface,
[oleautomation]) whose method implementation calls
ShellExecute*/CreateProcess*/WinExec/CreateFile*/RegSetValue*/URLDownloadToFile
on a method parameter Checked here: cpp.

## Reported

```
STDMETHODIMP CCtl::Run(BSTR cmd) { WinExec(_bstr_t(cmd), SW_HIDE); return S_OK; }
```

## Not reported

```
STDMETHODIMP CCtl::Run(BSTR cmd) { return E_NOTIMPL; }
```

## Suppress it

Put `rcanary: ignore RC6805` in a comment on the line, or on the line above.

