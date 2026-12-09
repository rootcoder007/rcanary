# Work units

One unit per commit. A unit is done when its acceptance test passes on Linux,
macOS and Windows and the rule has a line in `docs/CWE-COVERAGE.md`.

- [x] U1 C/C++ extractor. Tokenize `src/*.c`, `src/*.cpp` and headers; flag
      `gets()`, `strcpy()`/`strcat()` into fixed buffers, `sprintf()` into a
      fixed buffer, and `printf`/`Rprintf` with a non-literal format.
      Acceptance: a fixture with each defect yields RC3001-RC3004, the
      `snprintf`/`strncpy` control yields none, and R CMD check stays clean.
- [ ] U2 Rcpp interop taint. Follow an argument from an R call into a
      `// [[Rcpp::export]]` function and into a C++ sink.
      Acceptance: tainted `commandArgs()` reaches `system()` inside the
      exported function; a literal argument does not.
- [x] U3 CWE-22 zip-slip. `untar()`/`unzip()` on a tainted archive path.
      Acceptance: positive fixture and `exdir` + `basename` control.
- [x] U4 CWE-295 TLS verification. `ssl_verifypeer = 0` and
      `ssl_verifyhost = 0` in httr/curl calls.
      Acceptance: positive fixture, default-argument control.
- [x] U5 CWE-330 weak randomness. `sample()`/`runif()` assigned to a name
      matching token/secret/salt/id.
      Acceptance: positive fixture, `openssl::rand_bytes()` control.
- [x] U6 CWE-377 temporary files. `tempfile()` with a shared `tmpdir`, and
      literal `/tmp` paths in write calls.
      Acceptance: positive fixture, `tempdir()` control.
- [x] U7 CWE-732 permissions. `Sys.chmod(mode = "0777")`.
      Acceptance: positive fixture, `"0600"` control.
- [x] U8 CWE-79 XSS. `shiny::HTML()`/`htmltools::HTML()` on request data.
      Acceptance: positive fixture, `htmlEscape()` control.
- [x] U9 CWE-918 SSRF. `httr`/`curl` URL built from request data.
      Acceptance: positive fixture, allow-listed host control.
- [x] U10 CWE-1333 ReDoS. `grepl()`/`gsub()` pattern built from request data.
      Acceptance: positive fixture, fixed-pattern control.
- [ ] U11 SCA for known CVEs. Read `DESCRIPTION` and `renv.lock`, query OSV
      for each package/version, emit findings as SARIF with the CVE id.
      Acceptance: a lockfile pinning a known-vulnerable version reports it;
      an up-to-date lockfile reports nothing.
- [x] U12 Query API over the extracted facts (CodeQL-shaped select/where),
      so a user can write a rule without editing the package.
- [x] U13 CFG, reaching definitions and a data slice. `rcanary_slice()` and
      `rcanary slice PATH:LINE`. Acceptance: overwritten definitions are
      excluded, both branches of an `if` are included, a loop's back edge and
      loop-variable definition are included, the slice works inside a
      function, and a position in leading whitespace snaps to the statement.
- [x] U15 Python lockfile SCA. requirements.txt (== only), poetry.lock,
      uv.lock and Pipfile.lock are queried with ecosystem PyPI. Acceptance:
      pinned mcp/wcmatch versions are returned, a range is skipped, and the
      CRAN path is unchanged.
- [x] U16 Control dependence in the slice. `control = TRUE` adds the guarding
      `if` conditions and loop headers by a conservative backward CFG walk;
      `control = FALSE` is the data slice. Acceptance: the predicate appears
      only in control mode and is not duplicated when already a data node.
