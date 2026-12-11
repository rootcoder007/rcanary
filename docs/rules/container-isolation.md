# RC7041: Improper Isolation or Compartmentalization

- **Rule:** `RC7041`
- **Slug:** `container-isolation`
- **CWE:** CWE-653
- **Severity:** warning
- **Precision:** high
- **Languages:** dockerfile, yaml

## What it reports

aggregate: Dockerfile with no USER (or USER root/0) in the final stage;
compose/k8s privileged: true, pid/network_mode: host, hostPath mounts
of / or docker.sock, allowPrivilegeEscalation true; GitHub Actions
pull_request_target or workflow_run that checks out the PR head and
runs it with secrets/write token Checked here: dockerfile, yaml.

## Reported

```
FROM debian:12
RUN apt-get update
CMD ["app"]
```

## Not reported

```
FROM debian:12
RUN useradd -r app
USER app
CMD ["app"]
```

## Suppress it

Put `rkanary: ignore RC7041` in a comment on the line, or on the line above.

