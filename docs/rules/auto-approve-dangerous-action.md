# RC6019: Missing User Interaction for Potentially Unsafe Action

- **Rule:** `RC6019`
- **Slug:** `auto-approve-dangerous-action`
- **CWE:** CWE-356
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, json, yaml

## What it reports

Dangerous actions configured to run without human approval:
LangChain/agent flags allow_dangerous_code=True,
allow_dangerous_requests=True, PythonREPLTool/ShellTool with no
HumanApprovalCallbackHandler; agent configs with
auto_approve/autoApprove/yolo/dangerously-skip-permissions/bypassPermissions/--dangerously-skip-permissions;
package managers or deletion tools called with
-y/--yes/--force/--no-confirm inside library code invoked by users
(not CI) Checked here: python, json, yaml.

## Reported

```
agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)
```

## Not reported

```
agent = create_pandas_dataframe_agent(llm, df)
```

## Suppress it

Put `rcanary: ignore RC6019` in a comment on the line, or on the line above.

