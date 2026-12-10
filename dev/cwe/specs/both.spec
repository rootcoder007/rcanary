# Rules whose plan entry covers R and C/C++ together.
family: both
base: 4600

@ config-injection
sink: base::Sys.setenv:*
sink: base::Sys.setlocale:*
sink: base::options:*
sink: base::Sys.umask:1
sink: base::.libPaths:1
c,cpp rc \b(?:setenv\s*\(\s*"\s*"\s*,\s*(?!")\w|putenv\s*\(\s*(?!")\w)
bad: Sys.setenv(R_LIBS_USER = commandArgs(TRUE)[1])
good: Sys.setenv(R_LIBS_USER = match.arg(commandArgs(TRUE)[1], allowed_dirs))

@ fixed-shared-tmp-path
r re \b(?:writeLines|saveRDS|write\.csv|write|cat|file|file\.copy|download\.file|writeBin)\s*\([^\n]*["'](?:/tmp|/var/tmp|/dev/shm|C:/Windows/Temp)/[^"']*["']
c,cpp re \b(?:fopen|open|creat)\s*\(\s*"(?:/tmp|/var/tmp|/dev/shm)/[^"]*"\s*,\s*(?:"[wa]|[^)]*O_(?:WRONLY|RDWR|CREAT))(?![^)]*O_EXCL)
bad: writeLines(x, '/tmp/model.txt')
good: writeLines(x, tempfile(fileext = '.txt'))

@ argument-injection
r re \b(?:system2|processx::run|sys::exec_wait|sys::exec_internal)\s*\([^,]+,\s*(?:args\s*=\s*)?c\s*\((?:(?!["']--["'])[^\n])*?(?:input|req|request)\$
c,cpp rc \bexecv?p?\s*\([^;]*\bargv\b !! "\s*--\s*"
bad: system2('git', c('clone', shQuote(input$url)))
good: system2('git', c('clone', '--', shQuote(input$url)))

@ ldap-injection lang=c
c,cpp rc \bldap_search_(?:s|ext_s|st)\s*\(\s*[^,]+,[^,]+,[^,]+,\s*(?!")\w
r rc \b(?:curl::curl_fetch_\w+|httr::GET|GET)\s*\(\s*paste0?\s*\(\s*"\s*"\s*,\s*(?:input|req|request)\$ && ["']ldaps?://
python rc \.search_s\s*\([^)]*%[^)]*request\.|\.search_s\s*\([^)]*\+\s*request\.
bad: ldap_search_ext_s(ld, base, LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL, NULL, NULL, 0, &res);
good: ldap_search_ext_s(ld, base, LDAP_SCOPE_SUBTREE, "(uid=alice)", NULL, 0, NULL, NULL, NULL, 0, &res);

@ tainted-library-load also=CWE-706
sink: base::dyn.load:1
sink: base::library.dynam:1
sink: base::loadNamespace:1
sink: base::requireNamespace:1
r rc \b(?:library|require)\s*\(\s*(?:input|req|request)\$[^)]*character\.only\s*=\s*TRUE
c,cpp rc \b(?:dlopen|LoadLibrary(?:Ex)?[AW]?)\s*\(\s*(?!")\w
bad: dyn.load(Sys.getenv('MYLIB'))
good: dyn.load(system.file('libs', 'mylib.so', package = 'pkg'))

@ off-by-one-loop lang=c
c,cpp rc \bfor\s*\([^;]*;\s*(\w+)\s*<=\s*(?:XLENGTH|LENGTH|xlength|length|strlen|\w+\.size)\s*\([^)]*\)\s*;[^)]*\)[^;]*\[\s*\1\s*\]
r rc \bfor\s*\(\s*\w+\s+in\s+[01]\s*:\s*(?:length|nrow|ncol|NROW|NCOL)\s*\(
bad: for (R_xlen_t i = 0; i <= XLENGTH(x); i++) s += REAL(x)[i];
good: for (R_xlen_t i = 0; i < XLENGTH(x); i++) s += REAL(x)[i];

@ nonconstant-time-compare also=CWE-697
r rc \b(?:identical|all\.equal)\s*\(\s*(?:[\w$]*(?i:SIGNATURE|hmac|mac|token|secret|password|digest|api_?key)[\w$]*|openssl::(?:sha256|hmac)\s*\()
r rc [\w$]*(?i:signature|hmac|token|secret|password|api_?key)\w*\s*[!=]=\s*\w
bad: if (identical(req$HTTP_X_SIGNATURE, openssl::sha256(body, key))) ok()
good: if (isTRUE(openssl:::bytes_equal(sig, expected))) ok()

@ secret-in-argv
r rc \b(?:system|system2|processx::run|sys::exec_wait)\s*\([^\n]*(?:\b\w*(?i:password|passwd|secret|token|api_?key|credential)\w*\b|Sys\.getenv\s*\(\s*"\s*"\s*\))
r re \b(?:system|system2|processx::run|sys::exec_wait)\s*\([^\n]*(?:Sys\.getenv\s*\(\s*["']\w*(?i:pass|secret|token|key)\w*["']|["']--password=)
c,cpp rc \b(?:execv|execl|execvp|system|popen)\s*\([^;]*\b\w*(?i:password|passwd|secret|token)\w*\b
bad: system2("curl", c("-u", paste0(user, ":", Sys.getenv("PASSWORD")), url))
good: system2("curl", c("--netrc-file", netrc, url))

@ elevated-command
r re \b(?:system|system2|pipe|shell)\s*\(\s*["'](?:sudo|su\s+-c|doas|pkexec)\b
c,cpp rc \bset(?:e)?uid\s*\(\s*0\s*\)
bad: system("sudo apt-get install -y libssl-dev")
good: stop("install libssl-dev with your package manager")

@ unchecked-return
r rc (?m)^(?<!,\n)(?<!\(\n)[ \t]*(?:file\.copy|file\.rename|file\.remove|dir\.create|Sys\.chmod)\s*\([^\n]*\)\s*;?\s*$
c,cpp rc (?m)(?:^|[;{}])\s*(?:chdir|chroot|fread|fwrite|read|write|malloc|calloc|getrandom)\s*\([^;]*\)\s*;
bad: file.copy(src, dst)
good: if (!file.copy(src, dst)) stop("copy failed")

@ wrong-error-check lang=c
c,cpp rc \bmmap\s*\((?:[^()]|\([^()]*\))*\)\s*==\s*NULL
c,cpp rc \b(?:fopen|malloc|calloc|realloc)\s*\((?:[^()]|\([^()]*\))*\)\s*(?:<\s*0|==\s*-1)
c,cpp rc \b(?:read|write)\s*\((?:[^()]|\([^()]*\))*\)\s*==\s*NULL
r rc \bis\.null\s*\(\s*(?:file\.copy|dir\.create|system|file\.exists|grepl)\s*\(
bad: if (mmap(0, n, PROT_READ, MAP_PRIVATE, fd, 0) == NULL) return -1;
good: if ((p = mmap(0, n, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED) return -1;

@ permissive-umask
r re \bSys\.umask\s*\(\s*(?:mode\s*=\s*)?["']?0*(?:0|2|02|002)?["']?\s*\)(?<!\(\s\))
c,cpp rc \bumask\s*\(\s*0*(?:0|2|02)?\s*\)
bad: Sys.umask("000")
good: Sys.umask("077")

@ cleartext-http
r re \b(?:httr::)?(?:GET|POST|PUT|DELETE|VERB)\s*\(\s*["']http://(?!localhost|127\.0\.0\.1|\[::1\])
r re \b(?:httr2::request|curl::curl|curl::curl_fetch_\w+|url|jsonlite::fromJSON)\s*\(\s*["']http://(?!localhost|127\.0\.0\.1)
c,cpp re \bcurl_easy_setopt\s*\([^,]*,\s*CURLOPT_URL\s*,\s*"http://(?!localhost|127\.0\.0\.1)
bad: httr::POST("http://api.example.org/v1", httr::add_headers(Authorization = key))
good: httr::POST("https://api.example.org/v1", httr::add_headers(Authorization = key))

@ hardcoded-crypto-key
r re \b(?:openssl::aes_\w+_(?:en|de)crypt|sodium::(?:data_encrypt|auth_encrypt|data_tag)|digest::hmac)\s*\([^\n]*\bkey\s*=\s*(?:openssl::sha256\s*\(\s*)?(?:charToRaw\s*\(\s*)?["']
r re \bdigest::hmac\s*\(\s*["'][^"']+["']
c,cpp rc \bEVP_(?:Encrypt|Decrypt|Cipher)Init_ex\s*\([^;]*,\s*\(\s*(?:const\s+)?unsigned\s+char\s*\*\s*\)\s*"
bad: openssl::aes_cbc_encrypt(x, key = openssl::sha256(charToRaw("mykey")))
good: openssl::aes_cbc_encrypt(x, key = keyring_key())

@ weak-key-size
r rc \bopenssl::(?:rsa|dsa)_keygen\s*\(\s*(?:bits\s*=\s*)?(?:[1-9]\d{0,2}|1\d{3}|20[0-3]\d|204[0-7])\b
r re \bopenssl::ec_keygen\s*\(\s*["']P-192["']
r re \bcipher\s*=\s*["'](?:des|rc4|bf)
c,cpp rc \bRSA_generate_key(?:_ex)?\s*\([^,]*?,?\s*(?:[1-9]\d{0,2}|1\d{3}|20[0-3]\d|204[0-7])\s*[,)]
bad: openssl::rsa_keygen(bits = 1024)
good: openssl::rsa_keygen(bits = 3072)

@ fixed-seed
r rc \bset\.seed\s*\(\s*\d+\s*\)\s*;?\s*\n?[^\n]*\b\w*(?i:key|token|secret|pass|salt|nonce)\w*\s*<-\s*(?:sample|runif)\s*\(
c,cpp rc \bsrand(?:om)?\s*\(\s*\d+\s*\)
bad: set.seed(42); key <- sample(0:255, 32, TRUE)
good: key <- openssl::rand_bytes(32)

@ predictable-seed
r rc \bset\.seed\s*\([^\n]*\b(?:Sys\.time|Sys\.getpid|proc\.time|Sys\.Date|date)\s*\(
c,cpp rc \bsrand(?:om|48)?\s*\([^;]*\b(?:time|getpid|clock|gettimeofday)\s*\(
bad: set.seed(as.numeric(Sys.time()))
good: token <- openssl::rand_bytes(32)

@ check-then-use-file
r rc \bif\s*\(\s*!?\s*(?:file|dir)\.exists\s*\(\s*(\w+)\s*\)\s*\)\s*\{?\s*(?:writeLines|saveRDS|file\.create|dir\.create|file\.remove|unlink|file\.copy|write\.csv)\s*\([^\n]*\b\1\b
c,cpp rc (?s)\baccess\s*\(\s*(\w+)\s*,[^;]*\).{0,200}?\b(?:open|fopen|unlink|rename|chmod)\s*\(\s*\1\b
bad: if (!file.exists(f)) writeLines(x, f)
good: con <- file(f, open = "wx"); writeLines(x, con); close(con)

@ temp-file-permissive-mode
r rc (?s)\b(\w+)\s*<-\s*tempfile\s*\([^)]*\).{0,300}?\bSys\.chmod\s*\(\s*\1\s*,\s*"\s*"\s*\) && Sys\.chmod\s*\([^)]*["']0?[0-7][2367][0-7]["']|Sys\.chmod\s*\([^)]*["']0?[0-7][0-7][2367]["']
c,cpp rc \bopen\s*\([^;]*O_CREAT[^;]*,\s*0?6[0-7][2367]\s*\)
bad: f <- tempfile(); writeLines(tok, f); Sys.chmod(f, "0666")
good: f <- tempfile(); writeLines(tok, f); Sys.chmod(f, "0600")

@ swallowed-error
r rc (?m)^[ \t]*+(?>(?:(\w+)\s*<-\s*)?)[^\n]*?\btryCatch\s*\([^\n]*\berror\s*=\s*function\s*\(\s*\w*\s*\)\s*(?:NULL|NA|\{\s*\}|invisible\s*\(\s*\))\s*\)(?!\s*\n[ \t]*if\s*\(\s*!?\s*(?:is\.null|is\.na|inherits)\s*\(\s*\1\b)
r rc (?m)^\s*try\s*\([^\n]*silent\s*=\s*TRUE\s*\)\s*$
cpp rc \bcatch\s*\(\s*(?:\.\.\.|const\s+std::exception\s*&\s*\w*)\s*\)\s*\{\s*\}
bad: res <- tryCatch(dbExecute(con, sql), error = function(e) NULL)
good: res <- tryCatch(dbExecute(con, sql), error = function(e) stop("insert failed: ", conditionMessage(e), call. = FALSE))

@ catch-all-exception lang=cpp
cpp rc \bcatch\s*\(\s*\.\.\.\s*\)\s*\{(?:(?!\bthrow\b|Rf_error|Rcpp::stop|forward_exception_to_r)[^{}])*\}
r rc \b(?:tryCatch|withCallingHandlers)\s*\([^\n]*\bcondition\s*=\s*function
bad: try { f(); } catch (...) { return R_NilValue; }
good: try { f(); } catch (std::exception& e) { Rcpp::stop(e.what()); }

@ unclosed-resource
r rc \bfunction\s*\([^)]*\)\s*\{\s*(\w+)\s*<-\s*(?:file|url|gzfile|bzfile|xzfile|socketConnection|pipe|DBI::dbConnect|dbConnect)\s*\((?:(?!\bclose\s*\(|dbDisconnect|on\.exit|return\s*\(\s*\1)[^{}])*\}
c,cpp rc (?s)\bFILE\s*\*\s*(\w+)\s*=\s*fopen\s*\((?:(?!\bfclose\s*\(\s*\1|\breturn\s+\1).)*?\n?\}
bad: f <- function(p) { con <- file(p, "r"); readLines(con) }
good: f <- function(p) { con <- file(p, "r"); on.exit(close(con)); readLines(con) }

@ untrusted-search-path
sink: base::.libPaths:1
sink: base::Sys.setenv:PATH,R_LIBS,R_LIBS_USER,LD_LIBRARY_PATH
sink: base::library.dynam:lib.loc
sink: base::library:lib.loc
sink: base::loadNamespace:lib.loc
c,cpp rc \bsetenv\s*\(\s*"\s*"\s*,\s*(?!")\w && setenv\s*\(\s*"(?:PATH|LD_LIBRARY_PATH|LD_PRELOAD)"
bad: .libPaths(c(Sys.getenv("MYPKG_LIB"), .libPaths()))
good: lib <- normalizePath(file.path(tools::R_user_dir("mypkg"), "lib"), mustWork = TRUE); .libPaths(c(lib, .libPaths()))

@ relative-search-path-element
r re \bSys\.setenv\s*\(\s*PATH\s*=\s*paste0?\s*\(\s*["']\.?["']\s*,
r re \b\.libPaths\s*\(\s*c?\s*\(\s*["']\.{1,2}["']
r re \b(?:dyn\.load|library\.dynam)\s*\(\s*["'](?!/|[A-Za-z]:)[^"']+["']
c,cpp re \b(?:dlopen|LoadLibrary[AW]?)\s*\(\s*"[^"/\\]+"
bad: Sys.setenv(PATH = paste(".", Sys.getenv("PATH"), sep = .Platform$path.sep))
good: Sys.setenv(PATH = paste(R.home("bin"), Sys.getenv("PATH"), sep = .Platform$path.sep))

@ restore-without-on-exit
r rc \b(\w+)\s*<-\s*(?:options|par|setwd|Sys\.setenv|Sys\.setlocale)\s*\([^\n]*;\s*[^\n]*;\s*(?:options|par|setwd|Sys\.setlocale)\s*\(\s*\1\s*\) !! on\.exit
bad: old <- options(warn = 2); run(); options(old)
good: old <- options(warn = 2); on.exit(options(old), add = TRUE); run()

@ platform-inconsistent-call profile=quality
r rc \bparallel::mclapply\s*\( !! \.Platform\$OS\.type|Sys\.info
r rc \b(?:shell|shell\.exec|file\.symlink)\s*\( !! \.Platform\$OS\.type
c,cpp rc \b(?:strerror_r|vfork|_snprintf|strndup|stpcpy|memmem|getline)\s*\( !! #\s*if(?:def|ndef)?\b[^\n]*(?:_WIN32|__unix__|__linux__|__APPLE__)
bad: parallel::mclapply(xs, f, mc.cores = 4)
good: if (.Platform$OS.type == "windows") lapply(xs, f) else parallel::mclapply(xs, f, mc.cores = 4)

@ obsolete-function lang=c
c,cpp rc (?<![\w.>:])(?:bcopy|bzero|bcmp|usleep|gethostbyname|gethostbyaddr|inet_addr|inet_ntoa|asctime|ctime|sigset|utime|getwd)\s*\(
c rc (?<![\w.>:])r?index\s*\(\s*[^(),;]+,
c,cpp rc \b(?:STRING_PTR|VECTOR_PTR|SETLENGTH|SET_TRUELENGTH)\s*\(
bad: SEXP *p = STRING_PTR(x);
good: const SEXP *p = STRING_PTR_RO(x);
