# C and C++ rules. Detectors run on the tree-sitter-masked source: `rc`
# sees code with comments and string contents blanked (quotes kept).
family: c
base: 5000

@ c-dead-store-wipe
c,cpp rc \b(?:memset|R_memset)\s*\(\s*&?\s*(\w*(?i:key|pass|secret|token|seed)\w*)\s*,\s*0\s*,[^;]*;\s*(?:free\s*\(\s*\1\s*\)|return\b)

@ unbounded-alloca
c,cpp rc \b(?:__builtin_)?alloca\s*\(\s*(?!\d+\s*\))
c,cpp rc (?m)^\s*(?:char|int|long|double|float|unsigned\s+\w+|uint\d+_t|int\d+_t|size_t)\s+\w+\s*\[\s*[a-z_]\w*\s*\]\s*;

@ alloc-size-overflow
c,cpp rc \b(?:malloc|realloc|R_alloc|alloca)\s*\([^;()]*\b[a-z_]\w*\s*\*\s*[a-z_]\w*

@ write-what-where precision=low
c,cpp rc \*\s*\(\s*\w+\s*\*\s*\)\s*\(\s*\w+\s*\+\s*(?:asInteger|Rf_asInteger|ntohl|ntohs)\s*\([^;]*=\s*[^=;]*(?:asInteger|Rf_asInteger|ntohl|ntohs|INTEGER)\s*\(

@ buffer-underwrite
c,cpp rc \*\s*\w+\s*--\s*=(?!=) !! \w+\s*>\s*\w+\s*&&
c,cpp rc \b\w+\s*\[\s*\w+\s*-\s*\d+\s*\]\s*=(?!=) !! \b\w+\s*>\s*0\b

@ buffer-overread-length
c,cpp rc \b(?:memcpy|memmove|memcmp|fwrite|send|Rf_mkCharLen|mkCharLen)\s*\([^;]*\b(?:ntohl|ntohs|be16toh|be32toh|be64toh|le16toh|le32toh)\s*\(

@ buffer-underread
c,cpp rc \bwhile\s*\(\s*\*\s*(\w+)\s*!=[^)]*\)\s*\1\s*--
c,cpp rc \w+\s*\[\s*strlen\s*\([^)]*\)\s*-\s*1\s*\] !! \bstrlen\s*\([^)]*\)\s*>\s*0

@ unchecked-r-index
c,cpp rc (?s)\b(?:int|R_xlen_t|long)\s+(\w+)\s*=\s*(?:Rf_)?asInteger\s*\([^;]*;(?:(?!\bif\s*\().)*?\[\s*\1\s*\]

@ unchecked-length-field lang=r
c,cpp,go,rust rc (?s)(\w+)\s*(?::=|=)\s*(?:ntohl|ntohs|be32toh|le32toh|binary\.BigEndian\.Uint32|binary\.LittleEndian\.Uint32|u32::from_be_bytes|u32::from_le_bytes)\s*\([^;\n]*[;\n](?:(?!\bif\b).)*?\b(?:memcpy|malloc|read|make)\s*\([^;\n]*\b\1\b
r rc (?s)(\w+)\s*(?:<-|=)\s*readBin\s*\([^)]*"\s*"[^)]*\)(?:(?!stopifnot|\bif\b).)*?\b(?:readBin|readChar)\s*\([^)]*\bn(?:chars)?\s*=\s*\1\b
bad: n <- readBin(con, "integer", size = 4); body <- readBin(con, "raw", n = n)
good: n <- readBin(con, "integer", size = 4); stopifnot(n >= 0, n <= remaining); body <- readBin(con, "raw", n = n)

@ alloc-strlen-no-nul
c,cpp rc \b(?:malloc|R_alloc|Calloc|R_Calloc)\s*\(\s*strlen\s*\([^()]*\)\s*\)
c,cpp rc (\w+)\s*=\s*\(?[\w\s*]*\)?\s*malloc\s*\(\s*sizeof\s*\(?\s*\1\s*\)?\s*\)

@ multibyte-length
c,cpp rc \b(?:malloc|calloc|realloc)\s*\(\s*wcslen\s*\([^()]*\)\s*(?:\+\s*1\s*)?\)
javascript,typescript rc \b(?:Buffer\.alloc|Buffer\.allocUnsafe|new\s+Uint8Array)\s*\(\s*\w+\.length\s*\)

@ raw-as-cstring
c,cpp rc \b(?:strlen|strcpy|strcmp|strchr|strdup|mkChar|Rf_mkChar|mkString|Rf_mkString)\s*\(\s*\(\s*(?:const\s+)?(?:unsigned\s+)?char\s*\*\s*\)\s*RAW\s*\(

@ unchecked-delimiter-search
c,cpp rc \b(?:strchr|strrchr|strstr|memchr|strpbrk)\s*\([^;()]*(?:\([^()]*\))?[^;()]*\)\s*(?:\+\s*\d|->|\[)
python rc \.split\s*\(\s*["'][^)]*\)\s*\[\s*1\s*\] !! \bin\s+\w+
javascript,typescript rc \.split\s*\(\s*["'][^)]*\)\s*\[\s*1\s*\]

@ strncpy-no-nul
c,cpp rc \bstrncpy\s*\(\s*(\w+)\s*,[^;]*;(?!\s*\1\s*\[[^\]]*\]\s*=)

@ partial-string-compare
c,cpp rc \b(?:strncmp|memcmp)\s*\(\s*(\w+)\s*,\s*\w+\s*,\s*strlen\s*\(\s*\1\s*\)\s*\)

@ type-pun-buffer
c,cpp rc \*\s*\(\s*(?:const\s+)?(?:u?int(?:8|16|32|64)_t|int|long|double|float|unsigned)\s*\*\s*\)\s*\(?\s*(?:RAW\s*\(|\w+\s*\+|\w+\s*\))

@ strlen-minus-one
c,cpp rc \[\s*strlen\s*\([^()]*\)\s*-\s*1\s*\] !! \bstrlen\s*\([^()]*\)\s*>\s*0|\b\w+\s*>\s*0\s*&&

@ xlength-to-int
c,cpp rc \b(?:int|unsigned|long|unsigned\s+int)\s+\w+\s*=\s*(?:Rf_)?(?:XLENGTH|xlength|strlen)\s*\(
c,cpp rc \b(?:int|unsigned|long)\s+\w+\s*=\s*\w+\s*\.\s*(?:size|length)\s*\(\s*\)

@ ctype-signed-char
c,cpp rc \b(?:isalpha|isdigit|isspace|isalnum|isupper|islower|isxdigit|ispunct|isprint|toupper|tolower)\s*\(\s*(?:\*\s*\w+|\w+\s*\[[^\]]*\]|CHAR\s*\()

@ signed-size-arg
c,cpp rc (?s)\bint\s+(\w+)\s*=\s*(?:Rf_)?(?:asInteger|atoi|strtol)\s*\([^;]*;(?:(?!\bif\b|NA_INTEGER).)*?\b(?:memcpy|memset|malloc|fread|strncpy|R_alloc|allocVector)\s*\([^;]*\b\1\s*\)

@ unsigned-to-int
c,cpp rc \bint\s+\w+\s*=\s*(?:strlen|wcslen|fread|sizeof)\b
java rc \(\s*int\s*\)\s*(?:Files\.size|\w+\.length\(\)|\w+\.available\(\))
go rc \bint(?:32)?\s*\(\s*binary\.(?:BigEndian|LittleEndian)\.Uint64

@ early-exit-compare
c,cpp,javascript,typescript,java rc \bfor\s*\([^)]*\)\s*\{?\s*if\s*\(\s*\w*(?i:mac|tag|hmac|sig|signature|token|key)\w*\s*\[\s*\w+\s*\]\s*!=\s*\w+\s*\[\s*\w+\s*\]\s*\)\s*return
python rc for\s+\w+\s+in\s+[^:]+:\s*\n?\s*if\s+\w*(?i:mac|tag|hmac|sig|token|key)\w*\[\w+\]\s*!=\s*\w+\[\w+\]\s*:\s*\n?\s*return

@ free-without-zeroize
c,cpp rc \b(?:free|R_Free|Free)\s*\(\s*(\w*(?i:key|secret|seed|pass|priv|nonce)\w*|sk)\s*\) !! \b(?:explicit_bzero|memset_s|sodium_memzero|OPENSSL_cleanse|SecureZeroMemory)\s*\(

@ na-string-unchecked
c,cpp rc \b(?:fopen|strcmp|strlen|strcpy|open)\s*\(\s*(?:Rf_)?(?:CHAR|translateChar)\s*\(\s*STRING_ELT\s*\( !! NA_STRING

@ scalar-arg-unchecked
c,cpp rc (?s)\bSEXP\s+\w+\s*\(\s*SEXP\s+(\w+)[^)]*\)\s*\{(?:(?!LENGTH|length).)*?\b(?:INTEGER|REAL|LOGICAL)\s*\(\s*\1\s*\)\s*\[\s*0\s*\]

@ format-arg-count
c,cpp re \b(?:printf|Rprintf|REprintf|Rf_error|Rf_warning)\s*\(\s*"(?:[^"%\\]|\\.|%%)*%[-+ #0-9.*]*[diouxXeEfgGcsp](?:[^"%\\]|\\.|%%)*%[-+ #0-9.*]*[diouxXeEfgGcsp](?:[^"\\]|\\.)*"\s*,\s*[^,()]+\)
c,cpp re \b(?:printf|Rprintf|REprintf|Rf_error|Rf_warning)\s*\(\s*"(?:[^"%\\]|\\.|%%)*%[-+ #0-9.*]*[diouxXeEfgGcsp](?:[^"\\]|\\.)*"\s*\)
bad: Rprintf("%d of %d\n", i);
good: Rprintf("%d of %d\n", i, n);

@ length-field-unchecked
c,cpp rc \b(?:memcpy|memmove|fread|read)\s*\([^;]*\b\w+\s*(?:->|\.)\s*(?:len|length|size|count)\s*\) !! \bif\s*\([^)]*(?:->|\.)\s*(?:len|length|size|count)\s*[<>]

@ chroot-without-chdir
c,cpp rc \bchroot\s*\( !! \bchdir\s*\(

@ realloc-secret-buffer
c,cpp rc \brealloc\s*\(\s*\w*(?i:key|secret|password|token|passwd)\w*\s*,

@ exception-crosses-c-boundary
cpp rc (?s)extern\s+"\s*"\s+SEXP\s+\w+\s*\([^)]*\)\s*\{(?:(?!BEGIN_RCPP|\btry\b).)*?\bthrow\b
bad: extern "C" SEXP f(SEXP x) { if (!x) throw std::runtime_error("x"); return x; }
good: extern "C" SEXP f(SEXP x) { BEGIN_RCPP if (!x) throw std::runtime_error("x"); END_RCPP }

@ privilege-context-not-restored precision=low
c,cpp rc (?s)\bseteuid\s*\(\s*0\s*\)\s*;(?:(?!\bseteuid\s*\().)*?\breturn\b[^;]*;(?:(?!\breturn\b).)*?\bseteuid\s*\(

@ privilege-drop-order
c,cpp rc (?s)\bsetuid\s*\([^;]*;(?:(?!\bsetuid\b).)*?\b(?:setgid|setgroups)\s*\(

@ privilege-not-dropped
c,cpp rc \bchroot\s*\( !! \b(?:setuid|setgid|setresuid|setresgid)\s*\(

@ unchecked-setuid
c,cpp rc (?m)(?:^|[;{}])\s*(?:setuid|setgid|seteuid|setegid|setresuid|setresgid|setgroups|initgroups)\s*\([^;]*\)\s*;

@ secret-file-loose-mode
python rc \bos\.chmod\s*\([^)]*,\s*0o?[0-7]?[0-7][1-7][0-7]\s*\)
c,cpp rc \bchmod\s*\([^)]*,\s*0[0-7][4-7][4-7]\s*\)
r rc \bSys\.chmod\s*\([^)]*"\s*"[^)]*\) && Sys\.chmod\s*\([^)]*["'](?:0?6[46][46]|0?7[57][57])["']
bad: os.chmod("id_key", 0o644)
good: os.chmod("id_key", 0o600)

@ unverified-ownership precision=low lang=r
r rc \b(?:source|readRDS|load)\s*\(\s*file\.path\s*\(\s*Sys\.getenv\s*\(\s*"\s*" !! file\.info
python rc \b(?:open|importlib\.import_module|exec)\s*\(\s*os\.path\.join\s*\(\s*os\.(?:environ|getenv|path\.expanduser) !! st_uid
bad: source(file.path(Sys.getenv("HOME"), ".apprc"))
good: fi <- file.info(p, extra_cols = TRUE); if (fi$uname != Sys.info()[["user"]]) stop("not owned")

@ broken-chain-of-trust
java rc \bvoid\s+checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}
javascript,typescript rc \brejectUnauthorized\s*:\s*false
python rc \bcheck_hostname\s*=\s*False
go rc \bInsecureSkipVerify\s*:\s*true

@ cert-expiry-ignored
c,cpp rc \bX509_V_ERR_CERT_(?:HAS_EXPIRED|NOT_YET_VALID)\s*\)\s*\{?\s*return\s+1\b
java rc catch\s*\(\s*Certificate(?:Expired|NotYetValid)Exception\s+\w+\s*\)\s*\{\s*\}

@ revocation-check-off lang=java
java rc \bsetRevocationEnabled\s*\(\s*false\s*\)
java,properties re com\.sun\.net\.ssl\.checkRevocation\W+false
nginx re (?m)^\s*ssl_stapling\s+off\s*;

@ secret-in-registry lang=python
python re \bwinreg\.SetValueEx\s*\([^,]*,\s*["'](?i:[^"']*(?:pass|secret|token|key)[^"']*)["']
c,cpp re \bRegSet(?:ValueEx|KeyValue)[AW]?\s*\([^;]*"(?i:[^"]*(?:pass|secret|token)[^"]*)"
csharp re \.SetValue\s*\(\s*"(?i:[^"]*(?:pass|secret|token)[^"]*)"
bad: winreg.SetValueEx(k, "Password", 0, winreg.REG_SZ, pw)
good: winreg.SetValueEx(k, "Theme", 0, winreg.REG_SZ, theme)

@ secret-not-wiped
c,cpp rc (?s)\b(?:free|R_Free)\s*\(\s*(\w*(?i:key|secret|password|passwd|token)\w*)\s*\)(?<!explicit_bzero) !! \b(?:explicit_bzero|memset_s|OPENSSL_cleanse|sodium_memzero|SecureZeroMemory)\s*\(

@ unauthenticated-key-exchange precision=low lang=python
python rc \.exchange\s*\(\s*\w+\.from_public_bytes\s*\(\s*\w+\.recv\s*\(
c,cpp rc \b(?:DH_compute_key|EVP_PKEY_derive|X25519)\s*\( !! \b(?:EVP_DigestVerify|EVP_VerifyFinal|X509_verify|ED25519_verify)\b
javascript,typescript rc \.computeSecret\s*\( !! \bverify\s*\(

@ expired-key lang=python
python rc \bverify_exp["']?\s*[:=]\s*False
python re ["']verify_exp["']\s*:\s*False
c,cpp rc \bX509_V_FLAG_NO_CHECK_TIME\b
bad: jwt.decode(tok, key, algorithms=["HS256"], options={"verify_exp": False})
good: jwt.decode(tok, key, algorithms=["HS256"])

@ missing-crypto-step lang=java
java re Cipher\.getInstance\s*\(\s*"AES/ECB/
java re Cipher\.getInstance\s*\(\s*"RSA/ECB/NoPadding"
c,cpp rc (?m)^\s*EVP_DecryptFinal_ex\s*\([^;]*\)\s*;
r rc \bopenssl::aes_cbc_encrypt\s*\( !! \bhmac\b|sha256\s*\([^)]*key\s*=

@ low-entropy-seed lang=python
python rc \brandom\.seed\s*\(\s*(?:os\.getpid\s*\(\s*\)|int\s*\(\s*time\.time\s*\(\s*\)\s*\)|time\.time\s*\(\s*\))\s*\)
c,cpp rc \bsrand(?:om)?\s*\(\s*(?:getpid\s*\(\s*\)|\(\w+\)\s*time\s*\(|time\s*\()
go rc \brand\.Seed\s*\(\s*time\.Now\s*\(\s*\)\s*\.\s*Unix
javascript,typescript rc \bseedrandom\s*\(\s*Date\.now\s*\(
r rc \bset\.seed\s*\(\s*Sys\.getpid\s*\(

@ unchecked-entropy-source
c,cpp rc (?m)(?:^|[;{}])\s*(?:getrandom|getentropy|RAND_bytes|RAND_priv_bytes|BCryptGenRandom)\s*\([^;]*\)\s*;
c,cpp rc \bif\s*\(\s*!?\s*RAND_bytes\s*\([^;]*\)\s*\)

@ small-seed-space
c,cpp rc \bsrand(?:om)?\s*\([^;]*%\s*\d{1,5}\s*\)
python rc \brandom\.seed\s*\([^)]*(?:%\s*\d{1,5}|randint\s*\(\s*0\s*,\s*\d{1,5}\s*\))
r rc \bset\.seed\s*\(\s*sample\s*\(\s*1\s*:\s*\d{1,5}\s*,\s*1\s*\)

@ verify-result-truthy
c,cpp rc \bif\s*\(\s*!?\s*(?:EVP_VerifyFinal|EVP_DigestVerifyFinal|EVP_DigestVerify|X509_verify|RSA_verify|DSA_verify|ECDSA_verify)\s*\((?:[^()]|\([^()]*\))*\)\s*\)

@ reverse-dns-trust lang=java
java rc \.get(?:Canonical)?HostName\s*\(\s*\)\s*\.\s*(?:endsWith|equals|contains|startsWith)\s*\(
python rc \bsocket\.gethostbyaddr\s*\([^)]*\)\s*\[\s*0\s*\]\s*\.\s*endswith\s*\(
c,cpp rc (?s)\bgethostbyaddr\s*\(.*?\b(?:strcmp|strcasecmp|strstr|strncmp)\s*\(\s*\w+->h_name
go rc \bnet\.LookupAddr\s*\(

@ symlink-race-open
c,cpp rc (?s)\b(?:lstat|stat|access)\s*\(\s*(\w+)\s*,[^;]*\).{0,200}?\bf?open\s*\(\s*\1\s*,(?![^;)]*O_NOFOLLOW)

@ unsafe-signal-handler
c,cpp rc (?s)\bvoid\s+(\w+)\s*\(\s*int\s+\w+\s*\)\s*\{[^{}]*\b(?:malloc|free|printf|fprintf|Rprintf|REprintf|Rf_error|error|exit|syslog|longjmp)\s*\([^{}]*\}.*\b(?:signal\s*\(\s*SIG\w+\s*,\s*\1\s*\)|sa_handler\s*=\s*\1\b)
bad: static void h(int s) { Rprintf("caught %d\n", s); }¶void install(void) { signal(SIGINT, h); }
good: static volatile sig_atomic_t hit = 0;¶static void h(int s) { hit = 1; }¶void install(void) { signal(SIGINT, h); }

@ r-api-in-thread
c,cpp rc (?s)#pragma\s+omp\s+parallel[^\n]*\n\s*(?:for\s*\([^)]*\)\s*)?\{?[^;]*?\b(?:Rf_\w+|PROTECT|SET_VECTOR_ELT|SET_STRING_ELT|Rprintf|REprintf|R_CheckUserInterrupt|mkChar|allocVector|ScalarReal|ScalarInteger)\s*\(
bad: #pragma omp parallel for¶for (i = 0; i < n; i++) SET_VECTOR_ELT(out, i, Rf_ScalarReal(x[i]));
good: #pragma omp parallel for¶for (i = 0; i < n; i++) y[i] = x[i] * 2;

@ nonatomic-privilege-switch
c,cpp rc (?s)\bsetuid\s*\([^;]*;(?:(?!\bsetuid\b).){0,400}?\b(?:setgid|setegid|initgroups|setgroups)\s*\(

@ unchecked-divisor
c,cpp rc (?s)\b(?:R_xlen_t|int|long|size_t)\s+(\w+)\s*=\s*(?:Rf_)?(?:XLENGTH|LENGTH|xlength|length|nrows|ncols)\s*\([^;]*;(?:(?!\b\1\s*(?:==|!=|>|<|<=|>=)\s*0|\b0\s*(?:==|!=|<|>)\s*\1\b).)*?[%/]\s*\1\b

@ incomplete-state-switch lang=r
r rc \bswitch\s*\(\s*\w+\s*,(?:\s*\w+\s*=\s*(?:[^,()]|\((?:[^()]|\([^()]*\))*\))+,?)+\s*\)
bad: action <- switch(state, open = run(), closed = stop("closed")); action$ok
good: action <- switch(state, open = run(), closed = stop("closed"), stop("unknown state: ", state))

@ non-constant-time-compare
c,cpp rc \b(?:memcmp|strcmp|strncmp)\s*\(\s*\w*(?i:mac|hmac|tag|sig|signature|token|secret|digest|password)\w*\s*,
python rc \b\w*(?i:mac|hmac|signature|token|secret|digest|password)\w*\s*==\s*\w+ !! compare_digest
javascript,typescript rc \b\w*(?i:mac|hmac|signature|token|secret|digest)\w*\s*===?\s*\w+ !! timingSafeEqual
php rc \$\w*(?i:mac|hmac|signature|token|secret)\w*\s*===?\s*\$\w+ !! hash_equals

@ squattable-named-object
c,cpp re \bCreate(?:Mutex|Event|Semaphore|FileMapping|NamedPipe)[AW]?\s*\(\s*NULL\s*,[^;]*"(?:Global|Local)\\\\ !! ERROR_ALREADY_EXISTS
csharp re \bnew\s+Mutex\s*\([^)]*"Global\\\\ !! createdNew

@ ignored-status-return
c,cpp rc \bif\s*\(\s*(?:read|recv|fread)\s*\([^;]*\)\s*<\s*0\s*\)[^;]*;\s*\w+\s*\([^;]*sizeof
bad: if (read(fd, hdr, sizeof hdr) < 0) fail(); parse(hdr, sizeof hdr);
good: ssize_t n = read(fd, hdr, sizeof hdr); if (n != (ssize_t) sizeof hdr) fail(); parse(hdr, sizeof hdr);

@ generic-throw lang=cpp
cpp rc \bthrow\s+(?:"|\d|std::exception\s*\(\s*\))

@ leak-on-r-error
c,cpp rc (?s)\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc|strdup|R_Calloc)\s*\([^;]*;(?:(?!\bfree\s*\(\s*\1\b|\bR_Free\s*\(\s*\1\b).){0,300}?\b(?:Rf_error|error|Rcpp::stop|R_CheckUserInterrupt)\s*\(

@ resource-leak-sphere lang=r
r rc \b(\w+)\s*<-\s*(?:DBI::)?dbSend(?:Query|Statement)\s*\( !! dbClearResult
python rc (?m)^\s*(\w+)\s*=\s*\w+\.cursor\s*\(\s*\) !! \.close\s*\(|\bwith\b
bad: res <- dbSendQuery(con, sql); dbFetch(res)
good: res <- dbSendQuery(con, sql); on.exit(dbClearResult(res)); dbFetch(res)

@ fd-leak-to-child
c,cpp rc \bopen\s*\((?![^;]*O_CLOEXEC)[^;]*\)\s*; && \b(?:fork|vfork|posix_spawn|exec[lv]p?e?)\s*\(
c,cpp rc \bsocket\s*\((?![^;]*SOCK_CLOEXEC)[^;]*\)\s*; && \b(?:fork|vfork|posix_spawn|exec[lv]p?e?)\s*\(
good: int fd = open(key_path, O_RDONLY | O_CLOEXEC); if (fork() == 0) execvp(cmd, argv);

@ unchecked-lock-acquire lang=java
java rc (?m)(?:^|[;{}])\s*\w+\.tryLock\s*\([^;]*\)\s*;
c,cpp rc (?m)(?:^|[;{}])\s*pthread_mutex_trylock\s*\([^;]*\)\s*;
python rc (?m)^\s*\w+\.acquire\s*\(\s*(?:blocking\s*=\s*False|False|timeout\s*=)[^)]*\)\s*$
good: if (lock.tryLock()) { try { balance -= amt; } finally { lock.unlock(); } }

@ double-free
c,cpp rc (?s)\b(?:free|R_Free)\s*\(\s*(\w+)\s*\)\s*;(?:(?!\b\1\s*=[^=]).){0,300}?\b(?:free|R_Free)\s*\(\s*\1\s*\)

@ use-after-free
c,cpp rc (?s)\b(?:free|R_Free)\s*\(\s*(\w+)\s*\)\s*;(?:(?!\b\1\s*=[^=]).){0,300}?\b\1\s*(?:->|\[)

@ alt-channel-bind-then-chmod
c,cpp rc (?s)\bbind\s*\([^;]*;.{0,300}?\bchmod\s*\(\s*\w+\.sun_path
python rc (?s)\.bind\s*\([^)]*\).{0,300}?\bos\.chmod\s*\(

@ unprotected-window-messages
c,cpp rc \bChangeWindowMessageFilter(?:Ex)?\s*\([^;]*\bMSGFLT_(?:ADD|ALLOW)\b

@ signal-without-mask
c,cpp rc \bsignal\s*\(\s*SIG\w+\s*,\s*(?!SIG_IGN|SIG_DFL)\w+\s*\)
c,cpp rc \bsigaction\s*\( !! \bsig(?:emptyset|fillset|addset)\s*\(
good: struct sigaction sa = {0}; sigemptyset(&sa.sa_mask); sa.sa_handler = cleanup; sigaction(SIGTERM, &sa, NULL);

@ uninitialized-struct
c,cpp rc (?m)\bstruct\s+(?:addrinfo|sockaddr_\w+|sigaction|sockaddr)\s+\w+\s*;

@ strncpy-no-terminator
c,cpp rc (?s)\bstrncpy\s*\(\s*(\w+)\s*,[^;]*;(?:(?!\b\1\s*\[[^\]]*\]\s*=).){0,200}?\b(?:Rprintf|printf|strlen|strcmp|puts|mkChar)\s*\([^;]*\b\1\b

@ str-func-on-binary-buffer
c,cpp rc (?s)\b(?:recv|read|fread)\s*\([^,]*,\s*(\w+)\s*,[^;]*;.{0,200}?\b(?:strlen|strcpy|strcmp|strchr|mkChar)\s*\(\s*\1\s*\)

@ unchecked-returned-pointer precision=low
c,cpp rc \breturn\s+\w+\s*\+\s*\w+\s*\*\s*\d+\s*; !! \bif\s*\([^)]*[<>]

@ sizeof-pointer
c,cpp rc (?s)\(\s*(?:const\s+)?\w+\s*\*\s*(\w+)\s*[,)].{0,400}?\b(?:malloc|calloc|realloc|memset|memcpy|memmove|strncpy|snprintf|fread|fwrite|R_alloc)\s*\([^;]*\bsizeof\s*\(\s*\1\s*\)

@ pointer-scaled-twice
c,cpp rc (?s)\b(?:int|long|double|float|short|u?int(?:16|32|64)_t)\s*\*\s*\w+\s*=\s*\w+\s*\+[^;]*\bsizeof\s*\(

@ cross-object-pointer-diff precision=low
c,cpp rc (?s)\b(\w+)\s*=\s*malloc\s*\([^;]*\b(\w+)\s*=\s*malloc\s*\(.{0,200}?\b\2\s*-\s*\1\b

@ undefined-api-input
c,cpp rc \b(?:isalpha|isdigit|isspace|isalnum|isupper|islower|isxdigit|toupper|tolower)\s*\(\s*(?:\*\s*\w+|\w+\s*\[[^\]]*\])\s*\)
c,cpp rc \b(?:memcpy|strcpy|strncpy|sprintf)\s*\(\s*(\w+)\s*,\s*\1\s*\+
bad: if (isdigit(s[i])) n++;
good: if (isdigit((unsigned char) s[i])) n++;

@ unchecked-null-return
c,cpp rc (?s)\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc|strdup|fopen|getenv|strchr|strstr|R_ExternalPtrAddr|dlsym|R_GetCCallable)\s*\([^;]*;(?:(?!\b\1\s*(?:==|!=)|\(\s*!\s*\1\b|\bif\s*\(\s*\1\s*\)).){0,300}?\b\1\s*(?:->|\[)

@ signal-handler-unsafe-call
c,cpp rc (?s)\bvoid\s+(\w+)\s*\(\s*int\s+\w+\s*\)\s*\{[^{}]*\b(?:malloc|free|printf|fprintf|Rprintf|REprintf|Rf_\w+|exit|syslog)\s*\([^{}]*\}.*\bsignal\s*\(\s*SIG\w+\s*,\s*\1\s*\)
bad: void h(int s) { Rprintf("stop\n"); }¶void setup(void) { signal(SIGINT, h); }
good: volatile sig_atomic_t stop = 0;¶void h(int s) { stop = 1; }¶void setup(void) { signal(SIGINT, h); }

@ assign-in-condition
c,cpp,java,javascript,typescript,php rc \b(?:if|while)\s*\(\s*[\w.$>\[\]-]+\s*=(?!=)\s*[^=()][^()]*\)

@ switch-fallthrough
c,cpp,java,javascript,typescript,csharp rc (?s)\bcase\s+[^:]+:\s*(?:[^;{}]*;\s*)*?(?![^;]*\b(?:break|return|continue|goto|throw)\b)[^;{}:]+;\s*(?:case\b|default\s*:)

@ numeric-security-constant
c,cpp rc \b(?:open|creat|chmod|fchmod|mkdir|umask)\s*\([^;]*,?\s*\b0[0-7]{3}\s*\)
c,cpp rc \bRAND_bytes\s*\(\s*\w+\s*,\s*\d+\s*\)
good: chmod(path, S_IRUSR | S_IWUSR);

@ getlogin-call
c,cpp rc \b(?:getlogin|cuserid)\s*\(

@ umask-chmod-style
c,cpp rc \bumask\s*\(\s*0?[4-7][0-7][0-7]\s*\)
r rc \bSys\.umask\s*\(\s*"\s*"\s*\) && Sys\.umask\s*\(\s*["']0?[4-7][0-7][0-7]["']
python rc \bos\.umask\s*\(\s*0o?[4-7][0-7][0-7]\s*\)
bash rc (?m)^\s*umask\s+0?[4-7][0-7][0-7]\b
good: umask(022);

@ return-stack-address
c,cpp rc (?s)\{\s*(?:[^{}]*;)?\s*(?:char|int|double|float|long|unsigned\s+char|uint8_t)\s+(\w+)\s*\[[^\]]+\]\s*;[^{}]*\breturn\s+&?\s*\1\s*;

@ unsynchronized-shared-write
c,cpp rc #pragma\s+omp\s+parallel(?![^\n]*reduction)[^\n]*\n\s*(?:for\s*\([^)]*\)\s*)?\{?[^;]*?\b\w+\s*\+=
bad: #pragma omp parallel for¶for (i = 0; i < n; i++) total += x[i];
good: #pragma omp parallel for reduction(+:total)¶for (i = 0; i < n; i++) total += x[i];

@ fixed-address-pointer
c,cpp rc \(\s*\w+\s*\*\s*\)\s*(?:0x[0-9a-fA-F]*[1-9a-fA-F][0-9a-fA-F]*|[1-9]\d*)\b
cpp rc \breinterpret_cast\s*<[^>]*\*\s*>\s*\(\s*(?:0x[0-9a-fA-F]+|[1-9]\d*)\s*\)
