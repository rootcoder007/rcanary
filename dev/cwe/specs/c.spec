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
c,cpp rc (\w+)\s*=\s*\(?[\w\s*]*\)?\s*malloc\s*\(\s*sizeof\s*(?:\(\s*\1\s*\)|\1\b)\s*\)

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
c,cpp rc (?s)\bstrncpy\s*\(\s*(\w+)\s*,[^;]*;(?!\s*\1\s*\[[^\]]*\]\s*=)(?:(?!\b\1\s*\[[^\]]*\]\s*=).){0,300}?\b(?:str\w+|\w*printf|puts|mkChar\w*|Rf_mkChar\w*)\s*\([^;]*\b\1\b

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

@ revocation-check-off lang=java also=CWE-370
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
r rc \bswitch\s*\(\s*\w+\s*,(?>\s*\w+\s*=\s*(?:[^,()]++|\((?:[^()]++|\([^()]*+\))*+\))++,?)++\s*\)
bad: action <- switch(state, open = run(), closed = stop("closed")); action$ok
good: action <- switch(state, open = run(), closed = stop("closed"), stop("unknown state: ", state))

@ non-constant-time-compare also=CWE-1229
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

@ resource-leak-sphere lang=r also=CWE-619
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
c,cpp,java,javascript,typescript,php rc \b(?:if|while)\s*\(\s*(?:[\w.$\[\]]|->)+\s*=(?!=)\s*[^=()][^()]*\)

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

@ struct-cast-nonstruct precision=low
c,cpp rc (?s)\b(?:double|int|char)\s*\*\s*(\w+)\s*=\s*(?:REAL|INTEGER|RAW)\s*\([^;]*;.{0,200}?\(\s*struct\s+\w+\s*\*\s*\)\s*\1\b

@ non-portable-api precision=low profile=quality
c,cpp rc \b(?:fork|getpwuid|strsep|memmem|timegm|_beginthread|CreateProcess[AW]?|GetModuleFileName[AW]?)\s*\( !! #\s*if(?:def|ndef)?\b[^\n]*(?:_WIN32|__unix__|__linux__|__APPLE__|_POSIX)
good: #ifndef _WIN32¶pid_t p = fork();¶#endif

@ free-non-heap
c,cpp rc (?s)\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:REAL|INTEGER|LOGICAL|RAW|CHAR|DATAPTR|R_alloc|alloca|Rf_allocVector)\s*\([^;]*;.{0,300}?\b(?:free|R_Free|Free)\s*\(\s*\1\s*\)
c,cpp rc \bfree\s*\(\s*(?:&\s*\w+|"\s*")\s*\)

@ unlocked-secret-memory precision=low
c,cpp rc \b(?:unsigned\s+char|char|uint8_t)\s+\w*(?i:key|secret|password|seed|priv)\w*\s*\[\s*\d+\s*\]\s*; !! \b(?:mlock|VirtualLock|sodium_malloc|sodium_mlock|OPENSSL_secure_malloc)\s*\(

@ ssl-ctx-after-ssl-new
c,cpp rc (?s)\bSSL_new\s*\(\s*(\w+)\s*\).{0,400}?\bSSL_CTX_(?:set|use|load)_\w*\s*\(\s*\1\b

@ string-literal-pointer-compare lang=c
c rc (?:\bCHAR\s*\((?:[^()]|\([^()]*\))*\)|\bargv\s*\[[^\]]*\]|\b\w+)\s*[!=]=\s*"
java rc \b\w+\s*[!=]=\s*"(?!\s*"\s*\+) && \bString\b
java rc "\s*"\s*[!=]=\s*\w+
python rc \b\w+\s+is\s+(?:not\s+)?["']
bad: if (CHAR(STRING_ELT(x, 0)) == "yes") n++;
good: if (strcmp(CHAR(STRING_ELT(x, 0)), "yes") == 0) n++;

@ socket-reuseport
c,cpp rc \bsetsockopt\s*\([^;]*\bSO_REUSEPORT\b
python rc \.setsockopt\s*\([^)]*\bSO_REUSEPORT\b
go rc \bSO_REUSEPORT\b

@ reachable-assert
c,cpp rc (?s)\bSEXP\s+\w+\s*\([^)]*\)\s*\{[^}]*?\bassert\s*\([^;]*\b(?:asInteger|asReal|asLogical|Rf_as\w+|INTEGER|REAL|LENGTH|XLENGTH)\s*\(
rust rc \b\w+\.unwrap\s*\(\s*\) && \b(?:stdin|read_line|from_utf8|parse\s*::|env::args)
bad: SEXP f(SEXP n) { assert(Rf_asInteger(n) > 0); return n; }
good: SEXP f(SEXP n) { if (Rf_asInteger(n) <= 0) Rf_error("n must be positive"); return n; }

@ hook-argument-unvalidated precision=low
c,cpp rc \b(?:int|FILE\s*\*|ssize_t)\s*(?:open|fopen|read|write|stat)\s*\(\s*const\s+char\s*\*\s*(\w+)[^)]*\)\s*\{[^}]*\b(?:strlen|strcpy|memcpy)\s*\(\s*\1\b && \b(?:real_\w+|dlsym\s*\(\s*RTLD_NEXT)
bad: static int (*real_open)(const char *, int, ...);¶int open(const char *p, int f, ...) { log_len(strlen(p)); return real_open(p, f); }¶void init(void) { real_open = dlsym(RTLD_NEXT, "open"); }
good: static int (*real_open)(const char *, int, ...);¶int open(const char *p, int f, ...) { if (p) log_len(strnlen(p, 4096)); return real_open(p, f); }¶void init(void) { real_open = dlsym(RTLD_NEXT, "open"); }

@ privileged-api-misuse
c,cpp rc (?s)\bsetuid\s*\([^;]*;(?:(?!\bsetuid\b).){0,400}?\b(?:setgid|setegid|initgroups|setgroups)\s*\(
c,cpp rc (?m)(?:^|[;{}])\s*(?:setuid|seteuid|setgid|setegid|setresuid|setgroups|initgroups)\s*\([^;]*\)\s*;

@ non-reentrant-in-thread
c,cpp rc (?s)#pragma\s+omp\s+parallel[^\n]*\n\s*(?:for\s*\([^)]*\)\s*)?\{?[^;]*?\b(?:strtok|localtime|gmtime|asctime|ctime|rand|getpwnam|getenv|setenv|readdir|strerror|gethostbyname|tmpnam)\s*\(
c,cpp rc (?s)\bvoid\s*\*\s*(\w+)\s*\(\s*void\s*\*\s*\w*\s*\)\s*\{[^}]*\b(?:strtok|localtime|gmtime|asctime|ctime|rand|getpwnam|readdir|strerror|gethostbyname)\s*\(
bad: #pragma omp parallel for¶for (i = 0; i < n; i++) t[i] = localtime(&s[i])->tm_hour;
good: #pragma omp parallel for¶for (i = 0; i < n; i++) { struct tm b; localtime_r(&s[i], &b); t[i] = b.tm_hour; }

@ improper-initialization
c,cpp rc (?s)\b(?:int|long|double|size_t|char\s*\*)\s+(\w+)\s*;\s*if\s*\([^)]*\)\s*\1\s*=[^;]*;\s*return\s+\1\s*;

@ wrong-phase-operation lang=r
r rc (?s)(?<!on\.exit\()(?<!defer\()\bclose\s*\(\s*(\w+)\s*\)(?:(?!\}|\b\1\s*(?:<-|=[^=])).){0,200}?\b(?:readLines|writeLines|readRDS|readBin|writeBin|readChar|scan)\s*\(\s*\1\s*[,)]
r rc (?s)(?<!on\.exit\()(?<!defer\()\bdbDisconnect\s*\(\s*(\w+)\s*\)(?:(?!\}|\b\1\s*(?:<-|=[^=])).){0,200}?\bdb(?:GetQuery|Execute|SendQuery|WriteTable|ReadTable)\s*\(\s*\1\s*[,)]
good: lines <- readLines(con); close(con)

@ lock-not-released
c,cpp rc (?s)\bpthread_mutex_lock\s*\(\s*([^)]+)\).{0,300}?\breturn\b[^;]*;.{0,300}?\bpthread_mutex_unlock\s*\(\s*\1\)
java rc (?s)\b(\w+)\.lock\s*\(\s*\)\s*;(?:(?!\btry\b).){0,200}?\breturn\b
python rc (?m)^\s*(\w+)\.acquire\s*\(\s*\)\s*$ !! \.release\s*\(|\bwith\b

@ suspicious-control-flow
c,cpp,java,javascript,typescript,php rc \b(?:if|while)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;\s*\{

@ use-after-release
c,cpp rc (?s)\b(?:free|R_Free|fclose|close)\s*\(\s*(\w+)\s*\)\s*;(?:(?!\b\1\s*=[^=]|\n\}|\b(?:return|goto|break|continue|exit|else|error|Rf_error)\b).){0,300}?\b\w+\s*\(\s*\1\s*[,)]
r rc (?s)(?<!on\.exit\()(?<!defer\()\bclose\s*\(\s*(\w+)\s*\)(?:(?!\}|\b\1\s*(?:<-|=[^=])).){0,200}?\b(?!close\b)\w+\s*\(\s*\1\s*[,)]

@ double-release lang=r
r rc (?s)\bon\.exit\s*\(\s*close\s*\(\s*(\w+)\s*\).{0,500}?(?<!on\.exit\()\bclose\s*\(\s*\1\s*\)
r rc (?s)\bdbDisconnect\s*\(\s*(\w+)\s*\).{0,500}?\bdbDisconnect\s*\(\s*\1\s*\)
c,cpp rc (?s)\b(fclose|close|pthread_mutex_unlock)\s*\(\s*([^)]+)\)\s*;(?:(?!\b\2\s*=[^=]).){0,300}?\b\1\s*\(\s*\2\)
bad: f <- function(p) { con <- file(p); on.exit(close(con)); x <- readLines(con); close(con); x }
good: f <- function(p) { con <- file(p); on.exit(close(con)); readLines(con) }

@ dangerous-function
c,cpp re \b(?:sscanf|fscanf|scanf)\s*\([^;]*"[^"]*%(?:s|\[)
c,cpp rc \b(?:vsprintf|strtok|atoi|atol)\s*\(
good: sscanf(buf, "%63s", name);

@ narrowing-conversion
c,cpp rc \bint\s+\w+\s*=\s*(?:Rf_)?(?:XLENGTH|xlength)\s*\(
c,cpp rc \(\s*int\s*\)\s*(?:Rf_)?asReal\s*\(

@ swapped-arguments
c,cpp rc \bmemset\s*\(\s*[^,]+,\s*(?:sizeof\b[^,]*|\w*(?:len|size|n)\w*)\s*,\s*0\s*\)
c,cpp rc \bcalloc\s*\(\s*sizeof\b

@ unchecked-sexp-type
c,cpp rc (?s)\bSEXP\s+\w+\s*\(\s*SEXP\s+(\w+)[^)]*\)\s*\{(?:(?!TYPEOF|isReal|isInteger|isString|isLogical|coerceVector|asReal|asInteger).)*?\b(?:REAL|INTEGER|LOGICAL)\s*\(\s*\1\s*\)
bad: SEXP f(SEXP x) { double *p = REAL(x); return x; }
good: SEXP f(SEXP x) { if (TYPEOF(x) != REALSXP) Rf_error("x must be double"); double *p = REAL(x); return x; }

@ sizeof-pointer-length
c,cpp rc (?s)\b(?:char|int|double|unsigned\s+char)\s*\*\s*(\w+)\s*=[^;]*;.{0,300}?\b(?:memcpy|memset|strncpy|snprintf|fgets|read)\s*\(\s*\1\s*,[^;]*\bsizeof\s*(?:\(\s*\1\s*\)|\1\b)

@ wrong-size-variable
c,cpp rc \bstrncpy\s*\(\s*\w+\s*,\s*(\w+)\s*,\s*sizeof\s*(?:\(\s*\1\s*\)|\1\b)\s*\)
c,cpp rc \bmemcpy\s*\(\s*\w+\s*,\s*(\w+)\s*,\s*strlen\s*\(\s*\1\s*\)\s*\)

@ forbidden-low-level-call profile=quality
c,cpp rc \b(?:exit|_exit|abort|srand|rand|random)\s*\(
c,cpp rc \b(?:printf|puts|putchar)\s*\(
c,cpp rc \bfprintf\s*\(\s*(?:stdout|stderr)\b
good: if (n < 0) Rf_error("n must be non-negative");

@ unsafe-pointer-cast
c,cpp rc \(\s*int\s*\*\s*\)\s*REAL\s*\(|\(\s*double\s*\*\s*\)\s*INTEGER\s*\(

@ tainted-chown
c,cpp rc \b(?:chown|fchown|lchown|fchownat)\s*\([^;]*\b(?:atoi|strtol|strtoul)\s*\(\s*(?:getenv|argv)
bash rc \bchown\s+"?\$(?:1|\{1\}|@)

@ dead-store-secret-wipe
c,cpp rc \b(?:memset|bzero)\s*\(\s*(\w*(?i:key|pass|secret|seed|token)\w*)\s*,[^;]*;\s*free\s*\(\s*\1\s*\)

@ reliance-on-unspecified-behavior lang=r profile=quality
r rc \b1\s*:\s*(?:length|nrow|ncol|NROW|NCOL)\s*\(
c,cpp rc \b(\w+)\s*=\s*\1\s*(?:\+\+|--)
c,cpp rc \b(\w+)\s*\+\s*1\s*<\s*\1\b
good: for (i in seq_along(x)) f(x[i])

@ free-offset-pointer
c,cpp rc (?s)\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?malloc\s*\([^;]*;.{0,300}?\b\1\s*(?:\+\+|\+=|=\s*\1\s*\+).{0,300}?\bfree\s*\(\s*\1\s*\)
c,cpp rc \b(?:free|R_Free|realloc)\s*\(\s*(?:\w+\s*\+|&\s*\w+\s*\[)

@ mismatched-dealloc
c,cpp rc (?s)\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:R_alloc|S_alloc)\s*\([^;]*;.{0,300}?\bfree\s*\(\s*\1\s*\)
cpp rc (?s)\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc|strdup)\s*\([^;]*;.{0,300}?\bdelete\s*(?:\[\s*\])?\s*\1\b
cpp rc (?s)\b(\w+)\s*=\s*new\b[^;]*;.{0,300}?\bfree\s*\(\s*\1\s*\)

@ free-invalid-pointer
c,cpp rc (?s)\b(\w+)\s*=\s*(?:REAL|INTEGER|LOGICAL|RAW|CHAR|DATAPTR|getenv)\s*\([^;]*;.{0,300}?\bfree\s*\(\s*\1\s*\)

@ double-lock precision=low
c,cpp rc (?s)\bpthread_mutex_lock\s*\(\s*([^)]+)\)\s*;(?:(?!pthread_mutex_unlock).){0,300}?\bpthread_mutex_lock\s*\(\s*\1\)
bad: pthread_mutex_lock(&m); count++; pthread_mutex_lock(&m);
good: pthread_mutex_lock(&m); count++; pthread_mutex_unlock(&m);

@ double-unlock precision=low
c,cpp rc (?s)\bpthread_mutex_unlock\s*\(\s*([^)]+)\)\s*;(?:(?!pthread_mutex_lock).){0,300}?\bpthread_mutex_unlock\s*\(\s*\1\)
bad: if (err) { pthread_mutex_unlock(&m); goto out; }¶out: pthread_mutex_unlock(&m);
good: if (err) goto out;¶out: pthread_mutex_unlock(&m);

@ side-effect-in-short-circuit
c,cpp,java,javascript,typescript rc (?:&&|\|\|)\s*\(?[^;()&|]*(?:\+\+|--|\b(?:free|fclose|close|realloc|malloc)\s*\()
r rc (?:&&|\|\|)\s*\(\s*\w+\s*<-

@ lost-allocation-reference
c,cpp rc \b(\w+)\s*=\s*realloc\s*\(\s*\1\s*,
c,cpp rc (?m)(?:^|[;{}])\s*(?:malloc|calloc|strdup|fopen)\s*\([^;]*\)\s*;
good: void *t = realloc(p, n); if (!t) return -1; p = t;

@ lost-handle-reference
c,cpp rc (?s)\b(\w+)\s*=\s*(?:open|fopen|socket|opendir)\s*\([^;]*;(?:(?!\bclose\s*\(\s*\1|fclose\s*\(\s*\1|closedir\s*\(\s*\1).){0,200}?\b\1\s*=\s*(?:open|fopen|socket|opendir)\s*\(
good: fd = open(a, O_RDONLY); close(fd); fd = open(b, O_RDONLY);

@ handle-leak
c,cpp rc (?s)\b(\w+)\s*=\s*(?:fopen|opendir|popen)\s*\([^;]*;(?:(?!\b(?:fclose|closedir|pclose)\s*\(\s*\1).)*?\breturn\b !! \b(?:fclose|closedir|pclose)\s*\(
python rc (?m)^\s*\w+\s*=\s*open\s*\( !! \.close\s*\(
r rc \b\w+\s*<-\s*(?:file|url|gzfile|bzfile|xzfile|pipe|socketConnection)\s*\( !! \bclose\s*\(
good: FILE *f = fopen(p, "r"); if (!ok) { fclose(f); return -1; }

@ rsa-no-oaep lang=java
java re Cipher\.getInstance\s*\(\s*"RSA(?:/ECB/PKCS1Padding|/NONE/NoPadding|/ECB/NoPadding)?"\s*\)
c,cpp rc \bRSA_(?:public|private)_encrypt\s*\([^;]*\bRSA_(?:PKCS1|NO)_PADDING\b
c,cpp rc \bEVP_PKEY_CTX_set_rsa_padding\s*\([^;]*\bRSA_PKCS1_PADDING\b
python rc \bpadding\.PKCS1v15\s*\(
javascript,typescript rc \bRSA_PKCS1_PADDING\b
go rc \brsa\.EncryptPKCS1v15\s*\(
good: Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");

@ ioctl-method-neither-unprobed
c,cpp rc \bCTL_CODE\s*\([^)]*\bMETHOD_NEITHER\b !! \bProbeFor(?:Read|Write)\s*\(
good: #define IOCTL_X CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

@ ioctl-any-access
c,cpp rc \bCTL_CODE\s*\([^)]*\bFILE_ANY_ACCESS\s*\)
good: CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_ACCESS)

@ precedence-pitfall
c,cpp,java,javascript,typescript rc \b\w+\s*[&|^]\s*\w+\s*[!=]=
python rc \b\w+\s*[&|^]\s*\w+\s*[!=]=
c,cpp rc \b\w+\s*=\s*(?:open|fopen|read|write)\s*\([^;)]*\)\s*[<>]=?\s*0
good: if ((flags & MASK) == 0)

@ path-fn-small-buffer
c,cpp rc (?s)\bchar\s+(\w+)\s*\[\s*(?:[1-9]\d{0,2}|[1-3]\d{3}|40[0-8]\d|409[0-5])\s*\]\s*;.{0,200}?\b(?:realpath\s*\([^,]*,|getwd\s*\(|GetFullPathName[AW]?\s*\([^,]*,[^,]*,|PathCombine[AW]?\s*\(|PathAppend[AW]?\s*\()\s*\1\b

@ buffer-underrun-index precision=low
c,cpp rc (?s)\bint\s+(\w+)\s*=\s*(?:find|strcspn|\w*index\w*|asInteger)\s*\([^;]*;(?:(?!\bif\s*\(\s*\1\b).){0,100}?\b\w+\s*\[\s*\1\s*\]\s*=

@ out-of-bounds-write
c,cpp rc \bfor\s*\([^;]*;\s*\w+\s*<=\s*\w+\s*;[^)]*\)\s*\{?\s*(?:REAL|INTEGER|RAW|LOGICAL)\s*\(\s*\w+\s*\)\s*\[\s*\w+\s*\]\s*=
good: for (i = 0; i < n; i++) REAL(out)[i] = 0;

@ buffer-overread-end
c,cpp rc \bfor\s*\([^;]*;\s*(\w+)\s*<=\s*\w+\s*;[^)]*\)[^;]*\[\s*\1\s*\]

@ wrong-length-arg
c,cpp rc \bstrncat\s*\(\s*(\w+)\s*,[^,]*,\s*sizeof\s*(?:\(\s*\1\s*\)|\1\b)\s*\)

@ copy-uses-source-size
c,cpp rc \b(?:memcpy|memmove|strncpy)\s*\(\s*\w+\s*,\s*(\w+)\s*,\s*(?:sizeof\s*(?:\(\s*\1\s*\)|\1\b)|strlen\s*\(\s*\1\s*\))\s*\)

@ local-lock-object lang=cpp
cpp rc \{\s*std::mutex\s+\w+\s*;
java rc \{\s*(?:final\s+)?(?:Lock|ReentrantLock)\s+\w+\s*=\s*new\s+ReentrantLock
python rc (?m)^\s+(\w+)\s*=\s*threading\.Lock\s*\(\s*\)\s*\n\s+with\s+\1\b
bad: void f(){ std::mutex m; std::lock_guard<std::mutex> g(m); counter++; }
good: static std::mutex m; void f(){ std::lock_guard<std::mutex> g(m); counter++; }

@ untrusted-pointer-deref
c,cpp rc (?s)\b(\w+)\s*=\s*\([^)]*\*\s*\)\s*R_ExternalPtrAddr\s*\([^;]*;(?:(?!\bif\s*\(\s*!?\s*\1\b|R_ExternalPtrTag).){0,200}?\b\1\s*->

@ unchecked-pointer-offset precision=low
c,cpp rc \b\w+\s*\+\s*\w+\s*(?:\.|->)\s*(?:off|offset|pos|idx|index)\b !! \bif\s*\([^)]*(?:off|offset|pos|idx|index)\s*[<>]

@ uninit-pointer
c,cpp rc (?s)\b(?:char|int|double|void|unsigned\s+char|\w+_t)\s*\*\s*(\w+)\s*;\s*if\s*\([^)]*\)\s*\1\s*=[^;]*;\s*(?:free|\w+)\s*\(\s*\1\s*\)

@ premature-release lang=r
r rc (?s)\bon\.exit\s*\(\s*close\s*\(\s*(\w+)\s*\)\s*\)\s*;?\s*\n?\s*\1\s*\}?\s*$
r rc (?s)\bon\.exit\s*\(\s*close\s*\(\s*(\w+)\s*\)\s*\).{0,200}?\breturn\s*\(\s*\1\s*\)
bad: f <- function(p) {¶  con <- file(p, "r"); on.exit(close(con))¶  con¶}
good: f <- function(p) {¶  con <- file(p, "r"); on.exit(close(con))¶  readLines(con)¶}

@ shared-signal-handler
c,cpp rc (?s)\bsignal\s*\(\s*SIG\w+\s*,\s*(\w+)\s*\).{0,200}?\bsignal\s*\(\s*SIG\w+\s*,\s*\1\s*\)
good: signal(SIGHUP, on_hup); signal(SIGTERM, on_term);

@ unlock-without-lock precision=low
c,cpp rc (?s)\bgoto\s+(\w+)\s*;.{0,200}?\bpthread_mutex_lock\b.{0,300}?\b\1\s*:\s*pthread_mutex_unlock\b
bad: if (err) goto out; pthread_mutex_lock(&m); n++;¶out: pthread_mutex_unlock(&m);
good: pthread_mutex_lock(&m); if (err) goto out; n++;¶out: pthread_mutex_unlock(&m);

@ lock-order-inversion precision=low
c,cpp rc (?s)\b(?:pthread_mutex_)?lock\s*\(\s*&?(\w+)\s*\)\s*;\s*(?:pthread_mutex_)?lock\s*\(\s*&?(\w+)\s*\).{0,500}?\b(?:pthread_mutex_)?lock\s*\(\s*&?\2\s*\)\s*;\s*(?:pthread_mutex_)?lock\s*\(\s*&?\1\s*\)
bad: void f(void) { lock(a); lock(b); }¶void g(void) { lock(b); lock(a); }
good: void f(void) { lock(a); lock(b); }¶void g(void) { lock(a); lock(b); }

@ missing-lower-bound
c,cpp,java rc \bif\s*\(\s*(\w+)\s*<\s*\w+\s*\)\s*\w+\s*\[\s*\1\s*\]\s*= !! \b\w+\s*>=\s*0\b

@ sexp-type-unchecked
c,cpp rc (?m)^\s*(?:double|int)\s*\*\s*\w+\s*=\s*(?:REAL|INTEGER|LOGICAL)\s*\(\s*\w+\s*\)\s*; !! \b(?:TYPEOF|isReal|isInteger|isLogical|coerceVector)\s*\(
good: if (!isReal(arg)) Rf_error("arg must be double"); double *x = REAL(arg);

@ uninitialized-read
c,cpp rc (?s)\b(\w+)\s*=\s*PROTECT\s*\(\s*allocVector\s*\([^;]*;\s*if\s*\([^)]*\)\s*(?:REAL|INTEGER)\s*\(\s*\1\s*\)\s*\[[^\]]*\]\s*=[^;]*;[^{}]*\breturn\s+\1\b
good: SEXP r = PROTECT(allocVector(REALSXP, n)); memset(REAL(r), 0, n * sizeof(double)); if (k) REAL(r)[0] = 1; UNPROTECT(1); return r;

@ aggregate-missing-initialization
c,cpp rc (?s)\bstruct\s+\w+\s+(\w+)\s*;.{0,200}?\b(?:send|write|fwrite)\s*\([^;]*&\s*\1\s*,\s*sizeof

@ use-after-close lang=r
r rc (?s)\bclose\s*\(\s*(\w+)\s*\).{0,200}?\b(?:readLines|writeLines|readBin|writeBin|readChar|seek|scan)\s*\(\s*\1\s*[,)]
c,cpp rc (?s)\b(fclose|close|closedir)\s*\(\s*(\w+)\s*\)\s*;(?:(?!\b\2\s*=[^=]).){0,200}?\b(?:read|write|fread|fwrite|fgets|fprintf|lseek|fseek|readdir)\s*\(\s*(?:[^,;]*,\s*){0,3}\2\b
python rc (?s)\b(\w+)\.close\s*\(\s*\).{0,200}?\b\1\.(?:read|write|seek|readline)\s*\(
good: x <- readLines(con); close(con)

@ protect-imbalance precision=low
c,cpp rc (?s)\{(?:(?!\}).)*?\bPROTECT\s*\((?:(?!\}).)*?\bPROTECT\s*\((?:(?!\}|PROTECT\s*\().)*?\bUNPROTECT\s*\(\s*1\s*\)\s*;\s*return\b
bad: SEXP f(SEXP x) { SEXP a = PROTECT(allocVector(REALSXP, 1)); SEXP b = PROTECT(allocVector(REALSXP, 1)); UNPROTECT(1); return a; }
good: SEXP f(SEXP x) { SEXP a = PROTECT(allocVector(REALSXP, 1)); SEXP b = PROTECT(allocVector(REALSXP, 1)); UNPROTECT(2); return a; }

@ partial-compare
c,cpp rc \b(?:strncmp|memcmp)\s*\(\s*(\w+)\s*,\s*\w+\s*,\s*strlen\s*\(\s*\1\s*\)\s*\)
javascript,typescript rc \b\w*(?i:secret|token|password)\w*\.startsWith\s*\(
python rc \b\w*(?i:secret|token|password)\w*\.startswith\s*\(

@ reference-equality-compare
c rc \b\w+\s*[!=]=\s*"(?=\s*"\s*\))
java rc \b\w+\s*[!=]=\s*"
python rc \bis\s+(?:not\s+)?(?:["']|\d)
good: if (strcmp(s, "admin") == 0)

@ elidable-secret-wipe
c,cpp rc \b(?:memset|bzero)\s*\(\s*(\w*(?i:key|pass|secret|seed|token)\w*)\s*,[^;]*;\s*(?:free\s*\(\s*\1\s*\)|return\b)
make re (?m)^\s*(?:PKG_C(?:XX)?FLAGS|C(?:XX)?FLAGS)\b[^\n]*(?:-Ofast|-ffast-math|-funsafe-math-optimizations)

@ oversized-aggregate-type precision=low lang=r profile=quality
r rc \bsetClass\s*\(\s*"\s*"\s*,\s*(?:representation|slots)\s*\(\s*(?:[^(),]+(?:\([^()]*\))?\s*,\s*){30,}
cpp rc (?s)\b(?:struct|class)\s+\w+\s*\{(?:[^{};]*;){31,}\s*\}
bad: setClass("Big", representation(a1 = "M", a2 = "M", a3 = "M", a4 = "M", a5 = "M", a6 = "M", a7 = "M", a8 = "M", a9 = "M", a10 = "M", a11 = "M", a12 = "M", a13 = "M", a14 = "M", a15 = "M", a16 = "M", a17 = "M", a18 = "M", a19 = "M", a20 = "M", a21 = "M", a22 = "M", a23 = "M", a24 = "M", a25 = "M", a26 = "M", a27 = "M", a28 = "M", a29 = "M", a30 = "M", a31 = "M"))
good: setClass("Small", representation(model = "M", fit = "F"))

@ variadic-function profile=quality
c,cpp rc (?m)^\s*(?:static\s+)?[\w*\s]+\b(\w+)\s*\([^;{)]*,\s*\.\.\.\s*\)\s*\{ !! __attribute__\s*\(\(\s*format
java rc \b\w+\s*\.\.\.\s*\w+\s*\)\s*\{
csharp rc \bparams\s+\w+\[\]\s+\w+
bad: int sum(int n, ...) { va_list ap; va_start(ap, n); va_end(ap); return 0; }
good: int sum(int n, const int *xs) { return 0; }

@ thread-shared-mutable-static
c,cpp rc (?s)\bstatic\s+(?:int|long|double|unsigned|size_t)\s+(\w+)\s*;.{0,300}?\bvoid\s*\*\s*\w+\s*\(\s*void\s*\*[^)]*\)\s*\{[^}]*\b\1\s*(?:\+\+|--|\+=|-=|=[^=])

@ goto-outside-switch precision=low profile=quality
c,cpp rc (?s)\b(\w+)\s*:(?!:).{0,300}?\bgoto\s+\1\s*;

@ float-equality lang=r
r rc \b(?:mean|sqrt|sd|var|median)\s*\([^()]*\)\s*[!=]=\s*\d*\.\d+
r,python,javascript,typescript,java,c,cpp rc [!=]=\s*-?\d+\.\d*[1-9]\d*\b
c,cpp rc (?s)\b(?:double|float)\s+(\w+)\s*=[^;]*;.{0,200}?\b\1\s*[!=]=\s*\w
bad: if (mean(x) == 0.3) message("ok")
good: if (isTRUE(all.equal(mean(x), 0.3))) message("ok")

@ missing-release-call lang=r
r rc (?m)^\s*(\w+)\s*<-\s*(?:file|url|gzfile|bzfile|xzfile)\s*\( !! \bclose\s*\(
python rc (?m)^\s*\w+\s*=\s*open\s*\( !! \.close\s*\(
c,cpp rc \b\w+\s*=\s*fopen\s*\( !! \bfclose\s*\(
bad: con <- file(p, "r"); x <- readLines(con)
good: con <- file(p, "r"); on.exit(close(con)); x <- readLines(con)

@ complex-data-representation precision=low profile=quality
c,cpp rc \b\w+\s*\*\s*\*\s*\*\s*\w+

@ loop-var-modified-in-body
c,cpp,java,javascript,typescript rc \bfor\s*\(\s*(?:\w+\s+)?(\w+)\s*=[^;]*;[^;]*;[^)]*\)\s*\{[^{}]*\b\1\s*(?:\+\+|--|\+=|-=|=[^=])
r rc \bfor\s*\(\s*(\w+)\s+in\b[^{]*\{[^{}]*\b\1\s*<-
python rc (?m)^(\s*)for\s+(\w+)\s+in\b[^\n]*:\n(?:\1\s+[^\n]*\n)*?\1\s+\2\s*(?:\+=|-=|=[^=])

@ machine-dependent-representation lang=r profile=quality
r rc \breadBin\s*\((?![^)]*\bendian\s*=)[^)]*"\s*"[^)]*\)
c,cpp rc \(\s*(?:int|long|unsigned)\s*\)\s*\(\s*\w+\s*\*\s*\)
bad: n <- readBin(con, "integer", 1)
good: n <- readBin(con, "integer", 1, size = 4, endian = "little")

@ unencapsulated-machine-code precision=low lang=c profile=quality
c,cpp rc \b(?:_mm\d*_\w+|__builtin_ia32_\w+|vld1q?_\w+)\s*\( !! #\s*if(?:def)?\b[^\n]*(?:__SSE|__AVX|__ARM_NEON|__x86_64__|__aarch64__)
c,cpp rc \b(?:__asm__|asm)\s*(?:volatile\s*)?\(
bad: double sum(const double *x) { __m256d v = _mm256_loadu_pd(x); return v[0]; }
good: #ifdef __AVX__¶double sum(const double *x) { __m256d v = _mm256_loadu_pd(x); return v[0]; }¶#endif

@ excessive-goto profile=quality
c,cpp rc (?s)\bgoto\s+\w+\s*;(?:(?:(?!\n\}).)*?\bgoto\s+\w+\s*;){3}
bad: int f(int a) { if (a == 1) goto x; if (a == 2) goto y; if (a == 3) goto x; if (a == 4) goto y; x: return 1; y: return 2; }
good: int f(int a) { if (a == 1) goto out; return 0; out: return 1; }

@ wide-variable-scope precision=low profile=quality
c,cpp,java rc (?s)\{\s*(?:int|double|long|char)\s+(\w+)\s*;(?:(?!\b\1\b).)*?\bfor\s*\([^)]*\)\s*\{[^{}]*\b\1\s*=[^{}]*\}(?:(?!\b\1\b)[^{}])*\}
bad: void f(int *a, int *b, int n) { int tmp; for (int i = 0; i < n; i++) { tmp = a[i]; b[i] = tmp; } }
good: void f(int *a, int *b, int n) { for (int i = 0; i < n; i++) { int tmp = a[i]; b[i] = tmp; } }

@ nonreentrant-callback precision=low
c,cpp rc (?s)\bstatic\s+char\s+(\w+)\s*\[[^\]]*\]\s*;.{0,300}?\b(?:Rf_eval|R_tryEval|R_forceAndCall)\s*\(.{0,100}?\b\1\b
bad: static char buf[64]; void f(SEXP cb, SEXP env) { strcpy(buf, "x"); Rf_eval(cb, env); use(buf); }
good: void f(SEXP cb, SEXP env) { char buf[64]; strcpy(buf, "x"); Rf_eval(cb, env); use(buf); }

@ unchecked-size-input
c,cpp rc \b(?:allocVector|malloc|calloc|R_alloc)\s*\([^;]*\b(?:Rf_)?asInteger\s*\(
r rc \b(?:numeric|character|integer|vector|rep_len|seq_len)\s*\([^)]*\b(?:input|req|request)\$
good: int k = asInteger(n); if (k == NA_INTEGER || k < 0 || k > 1e7) Rf_error("n out of range"); SEXP out = PROTECT(allocVector(REALSXP, k));

@ unchecked-index-input
c,cpp rc \[\s*(?:Rf_)?asInteger\s*\(
c,cpp rc \b(?:VECTOR_ELT|STRING_ELT|SET_VECTOR_ELT|SET_STRING_ELT)\s*\(\s*\w+\s*,\s*(?:Rf_)?asInteger\s*\(
r rc \[\[\s*(?:input|req|request)\$
good: int k = asInteger(i); if (k < 0 || k >= XLENGTH(x)) Rf_error("i out of range"); double v = REAL(x)[k];

@ inconsistent-length-input
c,cpp rc \bfor\s*\([^;]*;[^;]*\b(?:XLENGTH|LENGTH)\s*\(\s*(\w+)\s*\)[^)]*\)[^;]*\b(?:REAL|INTEGER)\s*\(\s*(?!\1\b)(\w+)\s*\) !! \b(?:XLENGTH|LENGTH)\s*\(\s*\w+\s*\)\s*!=
good: if (XLENGTH(w) != XLENGTH(x)) Rf_error("length"); for(i=0;i<XLENGTH(x);i++) s += REAL(x)[i]*REAL(w)[i];

@ unbounded-alloc-in-loop precision=low
c,cpp rc \bfor\s*\([^;]*;[^;]*<\s*\w*(?:in|n_\w+|count|len)\w*\s*;[^)]*\)\s*\{?\s*\w+(?:\s*\[[^\]]*\])?\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|R_alloc)\s*\( !! \bif\s*\(\s*\w*(?:n_\w+|count|len)\w*\s*>
good: if (n_in > MAX_ITEMS) return -1; for(i=0;i<n_in;i++) p[i] = malloc(sz);

@ secret-freed-without-wipe
c,cpp rc \b(?:free|R_Free|delete)\s*\(?\s*(\w*(?i:key|secret|pass|seed|priv)\w*)\s*\)? !! \b(?:explicit_bzero|memset_s|sodium_memzero|OPENSSL_cleanse|SecureZeroMemory)\s*\(
good: explicit_bzero(key, keylen); free(key);

@ bad-shift-count
c,cpp,java,javascript,typescript,csharp rc (?<!\)\s)(?<!\))\b1[uU]?\s*<<\s*(?:3[2-9]|[4-9]\d|-\d)\b
r rc \bbitwShift[LR]\s*\([^,]*,\s*(?:3[2-9]|[4-9]\d|-\d)\s*\)
good: uint64_t m = (uint64_t) 1 << 32;

@ windows-reparse-point-follow precision=low lang=c
c,cpp rc \b(?:CreateFile|DeleteFile|MoveFileEx|SetFileSecurity)[AW]?\s*\([^;]*\b\w*(?i:programdata|temp)\w* !! FILE_FLAG_OPEN_REPARSE_POINT
bad: DeleteFileW(path_in_programdata);
good: HANDLE h = CreateFileW(path_in_programdata, DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);

@ spectre-v1-gadget
c,cpp rc \bif\s*\(\s*(\w+)\s*<\s*\w+\s*\)\s*\w+\s*=\s*\w+\s*\[\s*\w+\s*\[\s*\1\s*\][^\]]*\] !! \b(?:lfence|_mm_lfence|array_index_nospec)\b
good: if (i < n) { i = array_index_nospec(i, n); y = t[a[i] * 64]; }

@ ssb-gadget
c,cpp rc \*\s*(\w+)\s*=\s*\w+\s*;\s*\w+\s*=\s*\w+\s*\[\s*\*\s*\1\b !! \b(?:lfence|_mm_lfence)\b
good: *p = safe; _mm_lfence(); v = t[*p * 64];

@ dead-store-zeroization
c,cpp rc \bmemset\s*\(\s*(\w+)\s*,\s*0\s*,[^;]*;\s*return\b

@ nvm-write-in-loop lang=cpp
c,cpp rc (?s)\b(?:for\s*\(\s*;\s*;\s*\)|while\s*\(\s*(?:1|true)\s*\))\s*\{[^}]*\b(?:EEPROM\.(?:write|put)|eeprom_write_\w+|HAL_FLASH_Program|nvs_set_\w+|FLASH_ProgramWord)\s*\( !! \bEEPROM\.update\b|\bif\s*\([^)]*!=
bad: void loop() { for(;;){ EEPROM.write(0, counter++); delay(1000); } }
good: void loop() { for(;;){ if (EEPROM.read(0) != counter) EEPROM.update(0, counter); delay(1000); } }
