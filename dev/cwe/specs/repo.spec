# Repository metadata, manifests and ASP.NET configuration.
family: repo
base: 7700

@ missing-design-doc lang=r precision=low
repo absent (?i)(?:^|/)(?:ARCHITECTURE|DESIGN)(?:\.md|\.rst|\.txt)?$|(?:^|/)docs/(?:design|architecture)
bad: f <- function() 1
good: ==> R/a.R <==¶f <- function() 1¶==> ARCHITECTURE.md <==¶# Architecture

@ incomplete-design-doc lang=markdown file=ARCHITECTURE.md precision=low
markdown raw (?s)\A(?=.*^#)(?!.*(?i:data flow|control flow|initiali[sz]ation)).* && (?m)^#+\s*(?i:architecture|design)
bad: # Architecture¶¶Components: parser, engine, report.
good: # Architecture¶¶## Data flow¶Files go to the parser, then the engine.¶¶## Control flow¶The CLI drives one scan.¶¶## Initialization¶Rules load once.

@ long-source-file lang=r precision=low
* raw \A(?:[^\n]*\S[^\n]*\n(?:\s*\n)*){1000}
bad: x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1¶x <- 1
good: x <- 1

@ inconsistent-whitespace lang=r precision=low
r,python,c,cpp,java,javascript,typescript,go,bash,rust,php raw (?m)^\t+\S[\s\S]*^ {2,}\S|^ {2,}\S[\s\S]*^\t+\S
bad: f <- function() {¶	x <- 1¶    y <- 2¶}
good: f <- function() {¶  x <- 1¶  y <- 2¶}

@ missing-file-prologue lang=r precision=low
r,python,c,cpp,java,javascript,typescript,go,bash,rust raw \A(?![\s\S]{0,400}SPDX-License-Identifier)[\s\S]*\S
bad: f <- function() 1
good: # SPDX-License-Identifier: MIT¶f <- function() 1

@ generated-code-runtime-undeclared lang=cpp
repo xfile generated-runtime
bad: ==> src/RcppExports.cpp <==¶#include <Rcpp.h>¶==> DESCRIPTION <==¶Package: demo¶Imports: stats
good: ==> src/RcppExports.cpp <==¶#include <Rcpp.h>¶==> DESCRIPTION <==¶Package: demo¶LinkingTo: Rcpp¶Imports: Rcpp

@ platform-specific-dependency lang=dcf file=DESCRIPTION
dcf re (?m)^OS_type:\s*(?:unix|windows)\b
dcf re (?m)^(?:Imports|Depends):[^\n]*(?:\n\s[^\n]*)*\b(?:Rmpi|RDCOMClient|rJava|winch)\b
json re "os"\s*:\s*\[
text re (?m);\s*sys_platform\s*==
bad: Package: demo¶Imports: Rmpi
good: Package: demo¶Imports: parallel

@ unmaintained-dependency lang=dcf file=DESCRIPTION precision=low
dcf re (?m)^(?:Imports|Depends|Suggests|LinkingTo):[^\n]*(?:\n\s[^\n]*)*\b(?:rgdal|rgeos|maptools|RJSONIO|spgrass6|rgrass7)\b
json re "(?:request|node-uuid|nomnom|coffee-script|jade|gulp-util|left-pad)"\s*:
text,toml re (?mi)^\s*(?:pycrypto|nose|pyopenssl==0\.|python-jose)\b
bad: Package: demo¶Imports: rgdal
good: Package: demo¶Imports: sf

@ prohibited-api lang=c precision=low
c,cpp rc \b(?:gets|strcpy|strcat|sprintf|vsprintf|strtok|tmpnam|mktemp)\s*\(
r rc \b(?:library|require)\s*\(\s*(?:XML|RCurl)\s*\)
bad: void f(char *d, const char *s) { strcpy(d, s); }
good: void f(char *d, size_t n, const char *s) { snprintf(d, n, "%s", s); }

@ metadata-exposure lang=r
r rc \bfile\.(?:info|exists|size|mtime)\s*\(\s*(?:file\.path\s*\([^)]*)?(?:req|input|request)\$
python rc \bos\.(?:stat|path\.(?:exists|getsize|getmtime))\s*\(\s*(?:os\.path\.join\s*\([^)]*)?request\.
nginx re (?m)\bautoindex_exact_size\s+on\s*;|\bautoindex\s+on\s*;
bad: #* @get /stat¶function(req) file.info(req$args$path)
good: #* @get /stat¶function(req) list(ok = TRUE)

@ firmware-no-update-path lang=ini file=platformio.ini precision=low
repo absent (?i)(?:ota|dfu|mcuboot|bootloader|swupdate|update) && (?i)(?:^|/)(?:platformio\.ini|Kconfig|[^/]+\.ld)$
bad: [env:board]¶platform = espressif32
good: ==> platformio.ini <==¶[env:board]¶==> src/ota_update.c <==¶void ota_update(void) {}

@ untrusted-dependency-source lang=dcf file=DESCRIPTION
dcf re (?m)^Remotes:[^\n]*(?:\n\s[^\n]*)*?\b[\w.-]+/[\w.-]+\b(?![@#])(?=\s*(?:,|$))
dcf re (?m)^Additional_repositories:[^\n]*\bhttp://
json re "[^"]+"\s*:\s*"(?:git\+)?http://
bad: Package: demo¶Remotes: someuser/pkg
good: Package: demo¶Remotes: someuser/pkg@a1b2c3d

@ vulnerable-dependency lang=xml file=pom.xml precision=low
xml re (?s)<artifactId>\s*log4j-core\s*</artifactId>\s*<version>\s*2\.(?:[0-9]|1[0-4])(?:\.\d+)?\s*</version>
json re "lodash"\s*:\s*"[~^]?4\.17\.(?:[0-9]|1\d|20)"
text re (?mi)^\s*pyyaml\s*==\s*(?:[0-4]\.|5\.[0-3])
text re (?mi)^\s*django\s*==\s*(?:1\.|2\.[01])
bad: <project><dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></project>
good: <project><dependency><artifactId>log4j-core</artifactId><version>2.24.3</version></dependency></project>

@ weak-compiler-warnings lang=make file=src/Makevars
make re (?m)^\s*(?:PKG_C(?:XX)?FLAGS|C(?:XX)?FLAGS)\s*[+:]?=\s*[^\n]*(?:(?<!\S)-w(?!\S)|-Wno-\w[\w-]*)
rust re #!\[allow\(warnings\)\]
bad: PKG_CFLAGS = -w
good: PKG_CFLAGS = -Wall

@ aspnet-debug-compilation lang=xml file=web.config
xml re <compilation\b[^>]*\bdebug\s*=\s*"true"
bad: <configuration><system.web><compilation debug="true" targetFramework="4.8"/></system.web></configuration>
good: <configuration><system.web><compilation debug="false" targetFramework="4.8"/></system.web></configuration>

@ aspnet-custom-errors-off lang=xml file=web.config
xml re <customErrors\b[^>]*\bmode\s*=\s*"Off"
bad: <configuration><system.web><customErrors mode="Off"/></system.web></configuration>
good: <configuration><system.web><customErrors mode="RemoteOnly" defaultRedirect="/error"/></system.web></configuration>

@ aspnet-config-password lang=xml file=web.config
xml re (?i)\bconnectionString\s*=\s*"[^"]*\b(?:Password|Pwd)\s*=\s*(?!\$)[^;"]+
xml re (?i)<add\s+key\s*=\s*"[^"]*(?:pass|secret|key)[^"]*"\s+value\s*=\s*"[^"]+"
bad: <configuration><connectionStrings><add name="db" connectionString="Server=x;User Id=sa;Password=hunter2"/></connectionStrings></configuration>
good: <configuration><connectionStrings><add name="db" connectionString="Server=x;Integrated Security=true"/></connectionStrings></configuration>

@ aspnet-validation-disabled lang=xml file=web.config
xml re <pages\b[^>]*\bvalidateRequest\s*=\s*"false"|<httpRuntime\b[^>]*requestValidationMode\s*=\s*"2\.0"
csharp rc \[\s*(?:ValidateInput\s*\(\s*false\s*\)|AllowHtml)\s*\]
bad: <configuration><system.web><pages validateRequest="false"/></system.web></configuration>
good: <configuration><system.web><pages validateRequest="true"/></system.web></configuration>

@ aspnet-identity-impersonation lang=xml file=web.config
xml re <identity\b[^>]*\bimpersonate\s*=\s*"true"[^>]*\buserName\s*=
xml re <anonymousAuthentication\b[^>]*\buserName\s*=\s*"[^"]*(?i:admin|administrator)
bad: <configuration><system.web><identity impersonate="true" userName="DOMAIN\admin" password="x"/></system.web></configuration>
good: <configuration><system.web><identity impersonate="false"/></system.web></configuration>
