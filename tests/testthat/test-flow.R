# SPDX-License-Identifier: LicenseRef-Proprietary

# The injection rules follow request data through assignments in Python,
# JavaScript, Java, PHP and Go (flow detectors in inst/rules/builtin.dcf).

flow_case <- function(rule, file, bad, good) {
  scan <- function(code) {
    dir <- tempfile("flow")
    on.exit(unlink(dir, recursive = TRUE), add = TRUE)
    stopifnot(dir.create(dir))
    writeLines(code, file.path(dir, file))
    rcanary_scan(dir, include = rule, quiet = TRUE)$findings$rule
  }
  expect_true(rule %in% scan(bad), label = paste(rule, file, "bad"))
  expect_false(rule %in% scan(good), label = paste(rule, file, "good"))
}

test_that("command injection is followed outside R", {
  flow_case("RC1001", "a.py",
            c("h = request.args['host']", "cmd = 'ping ' + h", "os.system(cmd)"),
            c("h = shlex.quote(request.args['host'])", "os.system('ping ' + h)"))
  flow_case("RC1001", "a.js",
            c("const h = req.query.host;", "exec('ping ' + h);"),
            c("const h = 'localhost';", "exec('ping ' + h);"))
  flow_case("RC1001", "A.java",
            c("String h = request.getParameter(\"h\");",
              "Runtime.getRuntime().exec(\"ping \" + h);"),
            c("String h = \"localhost\";", "Runtime.getRuntime().exec(\"ping \" + h);"))
  flow_case("RC1001", "a.php",
            c("<?php", "$h = $_GET['h'];", "system('ping ' . $h);"),
            c("<?php", "$h = escapeshellarg($_GET['h']);", "system('ping ' . $h);"))
})

test_that("SQL built from request data is reported, parameters are not", {
  flow_case("RC1003", "a.py",
            c("u = request.args['u']", "cur.execute(\"SELECT * FROM t WHERE u = '\" + u + \"'\")"),
            c("u = request.args['u']", "cur.execute(\"SELECT * FROM t WHERE u = %s\", (u,))"))
  flow_case("RC1003", "a.js",
            c("const id = req.params.id;", "db.query(`SELECT * FROM t WHERE id = ${id}`);"),
            c("const id = req.params.id;", "db.query('SELECT * FROM t WHERE id = ?', [id]);"))
  flow_case("RC1003", "main.go",
            c("id := r.URL.Query().Get(\"id\")",
              "db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE id = %s\", id))"),
            c("id := r.URL.Query().Get(\"id\")", "db.Query(\"SELECT * FROM t WHERE id = $1\", id)"))
})

test_that("paths, eval, deserialisation, XSS and SSRF are followed", {
  flow_case("RC1004", "a.py",
            c("f = request.args['f']", "open('/srv/' + f)"),
            c("f = os.path.basename(request.args['f'])", "open('/srv/' + f)"))
  flow_case("RC1002", "a.js",
            c("const code = req.body.code;", "eval(code);"),
            c("const code = '1 + 1';", "eval(code);"))
  flow_case("RC1005", "a.py",
            c("blob = request.data", "obj = pickle.loads(blob)"),
            c("blob = open('cache.pkl', 'rb').read()", "obj = pickle.loads(blob)"))
  flow_case("RC1014", "a.php",
            c("<?php", "$n = $_GET['n'];", "echo 'Hello ' . $n;"),
            c("<?php", "$n = htmlspecialchars($_GET['n']);", "echo 'Hello ' . $n;"))
  flow_case("RC1015", "a.py",
            c("u = request.args['url']", "requests.get(u)"),
            c("u = 'https://api.example.org'", "requests.get(u)"))
})
