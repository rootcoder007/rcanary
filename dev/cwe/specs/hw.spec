# Hardware description rules (Verilog/SystemVerilog via the C-style
# comment lexer; VHDL via the `--` lexer). Signal names carry the
# semantics, so most of these are name-driven and marked low or medium.
family: hw
base: 8000

@ narrow-loop-counter lang=c
c,cpp rc \bfor\s*\(\s*(?:unsigned\s+char|uint8_t|uint16_t|short|unsigned\s+short|char)\s+(\w+)\s*=[^;]*;\s*\1\s*(?:<|<=|!=)\s*(?!\d)\w
verilog rc \breg\s*\[\s*[0-7]\s*:\s*0\s*\]\s*(\w+)\s*;[\s\S]*?\b\1\s*<=\s*\1\s*\+\s*1
bad: for (unsigned char i = 0; i < n; i++) s += x[i];
good: for (size_t i = 0; i < n; i++) s += x[i];

@ hdl-debug-no-access-control lang=verilog precision=low
verilog rc \balways\s*@\s*\(\s*posedge\s+tck\s*\)[^;]*\bif\s*\(\s*(?:dbg|dmi|jtag)\w*(?![^)]*(?:auth|unlock|lc_|lifecycle))[^)]*\)\s*\w+\s*<=
bad: always @(posedge tck) if (dbg_wr) secret_reg <= tdi_data;
good: always @(posedge tck) if (dbg_wr && dbg_unlocked) secret_reg <= tdi_data;

@ coarse-access-control lang=verilog precision=low
verilog rc \bif\s*\(\s*!\s*lock\s*\)\s*case\s*\(\s*addr\s*\)\s*\w+\s*,\s*\w+\s*,
bad: if (!lock) case (addr) KEY_A, KEY_B, CFG: regs[addr] <= wdata; endcase
good: case (addr) KEY_A: if (!key_a_lock) regs[addr] <= wdata; CFG: if (!cfg_lock) regs[addr] <= wdata; endcase

@ hdl-lock-bit-clearable lang=verilog
verilog rc \bif\s*\(\s*(?:we|wr_en|write)\w*(?![^)]*lock)[^)]*\)\s*(\w*lock\w*)\s*<=\s*(?!\1\s*\|)[^;]*wdata
vhdl rc (?i)\bif\s+(?:we|wr_en)\w*\s*=\s*'1'\s+then\s+(\w*lock\w*)\s*<=\s*wdata
bad: always @(posedge clk) if (we) lock <= wdata[0];
good: always @(posedge clk) if (we && !lock) lock <= lock | wdata[0];

@ hdl-lock-lost-on-power-transition lang=verilog precision=low
verilog rc \bif\s*\(\s*\w*(?:wake|sleep|resume|retention|pwr|power)\w*\s*\)\s*\w*lock\w*\s*<=\s*1'b0
bad: if (wake_from_sleep) lock <= 1'b0;
good: if (!rst_n) lock <= 1'b0;

@ hdl-register-missing-lock lang=verilog precision=low
verilog rc \bif\s*\(\s*we\w*\s*&&\s*addr\s*==\s*\w+\s*\)\s*(?:\w*(?:key|fuse|ctrl|cfg|pmp|mpu)\w*)\s*<=\s*wdata !! \block\b
bad: if (we && addr == CFG) cfg <= wdata;
good: if (we && addr == CFG && !cfg_lock) cfg <= wdata;

@ hdl-debug-overrides-lock lang=verilog
verilog rc \(\s*!\s*\w*lock\w*\s*\|\|\s*\w*(?:debug|dbg|scan|test)\w*\s*\)
vhdl rc (?i)\(\s*\w*lock\w*\s*=\s*'0'\s+or\s+\w*(?:debug|dbg|scan|test)\w*
bad: if (we && (!lock || debug_mode)) key <= wdata;
good: if (we && !lock) key <= wdata;

@ undocumented-feature-switch lang=verilog precision=low
verilog rc \bif\s*\(\s*\w*(?:chicken|defeature|backdoor|hidden)\w*
r re (?i)\bSys\.getenv\s*\(\s*["']\w*(?:skip|disable|no)_?(?:auth|check|verify|ssl|tls)\w*["']
bad: if (chicken_bits[3]) skip_auth <= 1'b1;
good: if (cfg_feature_en[3]) fast_path <= 1'b1;

@ hdl-fuse-readable-in-debug lang=verilog
verilog rc \bassign\s+\w*(?:dbg|jtag|scan)\w*\s*=\s*\w*(?:dbg|debug|jtag)\w*\s*\?\s*\w*(?:fuse|otp|efuse)\w*
bad: assign dbg_rdata = dbg_en ? fuse_key : 32'h0;
good: assign dbg_rdata = (dbg_en && lc_dev_state) ? fuse_status : 32'h0;

@ hdl-no-glitch-protection lang=verilog precision=low
verilog rc \bassign\s+\w*(?:boot_ok|auth_ok|secure|verified)\w*\s*=\s*\(\s*\w+\s*==\s*1'b1\s*\)
bad: assign boot_ok = (sig_check == 1'b1);
good: assign boot_ok = (sig_check == 8'hA5) && (sig_check_n == 8'h5A);

@ shared-state-inconsistency lang=r precision=low
r rc \bmemoise(?:::memoise)?\s*\(\s*function\s*\([^)]*\)\s*(?:DBI::)?db(?:GetQuery|ReadTable)\s*\(
python rc @(?:functools\.)?lru_cache\b[^\n]*\n\s*def\s+\w+\s*\([^)]*\)\s*:\s*\n\s+return\s+\w+\.execute\s*\(
bad: get_user <- memoise::memoise(function(id) dbGetQuery(con, q))
good: get_user <- function(id) dbGetQuery(con, q)

@ hdl-fuse-unblown-secure lang=verilog
verilog rc \bassign\s+\w*(?:secure|lock|dbg_dis|debug_dis)\w*\s*=\s*(?:~|!)\s*\w*(?:fuse|otp|efuse)\w*
verilog rc \bassign\s+\w*(?:secure|lock|dbg_dis)\w*\s*=\s*\(\s*\w*(?:fuse|otp)\w*\s*==\s*(?:1'b)?0\s*\)
bad: assign secure_mode = ~fuse_blown;
good: assign secure_mode = fuse_blown;

@ early-exit-secret-compare lang=c
c,cpp rc \bfor\s*\([^)]*\)\s*if\s*\(\s*\w*(?i:mac|key|token|pass|hash|sig|digest)\w*\s*\[\s*\w+\s*\]\s*!=\s*\w+\s*\[\s*\w+\s*\]\s*\)\s*return
r rc \bfor\s*\([^)]*\)\s*if\s*\(\s*\w*(?i:mac|key|token|hash|sig)\w*\s*\[\s*\w+\s*\]\s*!=\s*\w+\s*\[\s*\w+\s*\]\s*\)\s*return
bad: for(i=0;i<n;i++) if(mac[i]!=exp[i]) return 0;
good: d = 0; for(i=0;i<n;i++) d |= mac[i]^exp[i]; return d == 0;

@ secret-dependent-branch lang=c precision=low
c,cpp rc \bif\s*\(\s*\w*(?i:key|secret|priv|exp)\w*\s*\[\s*\w+\s*\]\s*&\s*\d
c,cpp rc \bif\s*\(\s*\(\s*\w*(?i:key|secret|exp)\w*\s*>>\s*\w+\s*\)\s*&\s*1
bad: if (key[i] & 1) r = mul(r, b);
good: r = ct_select(key[i] & 1, mul(r, b), r);

@ hw-control-interface-write lang=c
c,cpp re \bf?open\s*\(\s*"/(?:dev/cpu/\d+/msr|dev/mem|sys/class/powercap/[^"]*|sys/devices/system/cpu/[^"]*cpufreq[^"]*)"
c,cpp rc \b(?:wrmsr|ioperm|iopl)\s*\(
r re \b(?:writeLines|file|cat)\s*\([^)]*["']/(?:dev/cpu/\d+/msr|dev/mem|sys/class/powercap/|sys/devices/system/cpu/)
bash re >\s*/sys/(?:class/powercap|devices/system/cpu/[^\s]*cpufreq)
bad: fd = open("/dev/cpu/0/msr", O_RDWR);
good: fd = open("/var/lib/app/state", O_RDWR);

@ hdl-debug-no-key-clear lang=verilog
verilog rc \bif\s*\(\s*\w*(?:debug|dbg|jtag|test_mode)\w*\s*\)\s*\w+\s*<=\s*\w*(?:key|secret)\w*\s*;
bad: if (debug_en) dbg_out <= key_reg;
good: if (debug_en) begin dbg_out <= 32'h0; key_reg <= '0; end

@ hdl-fsm-no-safe-default lang=verilog
verilog rc (?s)\bcase\s*\(\s*\w*state\w*\s*\)(?:(?!\bdefault\b|\bendcase\b).)*\bendcase\b
vhdl rc (?is)\bcase\s+\w*state\w*\s+is(?:(?!\bwhen\s+others\b|\bend\s+case\b).)*\bend\s+case\b
bad: case (state) IDLE: nxt = RUN; RUN: nxt = IDLE; endcase
good: case (state) IDLE: nxt = RUN; RUN: nxt = IDLE; default: nxt = IDLE; endcase

@ hdl-reg-write-no-access-check lang=verilog
verilog rc \bif\s*\(\s*we\w*\s*&&\s*addr\s*==\s*\w+\s*\)\s*\w*(?:lock|key|sec|policy|cfg_)\w*\s*<=\s*wdata
bad: if (we && addr==LOCK_A) lock <= wdata;
good: if (we && addr==LOCK_A && priv_ok) lock <= wdata;

@ hdl-data-before-check lang=verilog precision=low
verilog rc \bassign\s+\w*(?:rdata|data_out|resp_data)\w*\s*=\s*\w+\s*\[\s*\w+\s*\]\s*; !! \b(?:access_ok|grant|allowed)\b
bad: assign rdata = mem[addr];
good: assign rdata = access_ok ? mem[addr] : '0;

@ encoding-as-protection lang=r precision=low
r rc \b\w*(?:\$)?\w*(?i:pw|pass|password|secret|token)\w*\s*<-\s*(?:jsonlite::base64_enc|base64enc::base64encode|openssl::base64_encode)\s*\(
javascript,typescript rc \b\w*(?i:pw|pass|password|token)\w*\s*=\s*btoa\s*\(
python rc \b\w*(?i:pw|pass|password|token)\w*\s*=\s*base64\.b64encode\s*\(
bad: cfg$pw <- jsonlite::base64_enc(charToRaw(pw))
good: cfg$pw <- sodium::password_store(pw)

@ hdl-policy-control-wider lang=verilog
verilog rc \blocalparam\s+(?:\[[^\]]*\]\s*)?\w*CP_POLICY\w*\s*=\s*\d*'h[Ff_]+\s*;
bad: localparam CP_POLICY = 32'hFFFF_FFFF;
good: localparam CP_POLICY = 32'h0000_0001;

@ hdl-duplicate-security-token lang=verilog
verilog rc \blocalparam\s+\w*(?:SAI|TOKEN|AGENT_ID)\w*\s*=\s*(\d*'[hbd][0-9A-Fa-f_]+)\s*;[\s\S]*?\blocalparam\s+\w*(?:SAI|TOKEN|AGENT_ID)\w*\s*=\s*\1\s*;
bad: localparam CPU_SAI = 4'h1; localparam DMA_SAI = 4'h1;
good: localparam CPU_SAI = 4'h1; localparam DMA_SAI = 4'h2;

@ hdl-security-reg-no-reset lang=verilog
verilog rc \balways(?:_ff)?\s*@\s*\(\s*posedge\s+clk\s*\)\s*(?!begin\s*if\s*\(\s*!?\s*rst)\w*(?:lock|key|sec|policy|cfg_)\w*\s*<=
bad: always_ff @(posedge clk) lock <= lock_n;
good: always_ff @(posedge clk or negedge rst_n) if (!rst_n) lock <= 1'b0; else lock <= lock_n;

@ hdl-boot-mem-writable lang=verilog precision=low
verilog rc \bif\s*\(\s*we\w*(?![^)]*(?:lock|boot_done|priv))[^)]*\)\s*boot\w*\s*\[\s*\w+\s*\]\s*<=
bad: if (we) boot_sram[addr] <= wdata;
good: if (we && !boot_done) boot_sram[addr] <= wdata;

@ hdl-security-port-miswired lang=verilog
verilog rc \.\s*\w*(?:lock|debug|jtag|sai|prot|rst|scan)\w*\s*\(\s*(?:\d*'[bh][01]|'[01]|)\s*\)
bad: u_aes u0 (.clk(clk), .debug_en(1'b1), .key_lock());
good: u_aes u0 (.clk(clk), .debug_en(dbg_en_q), .key_lock(key_lock_q));

@ hdl-hardcoded-key lang=verilog
verilog rc \blocalparam\s+(?:\[\s*\d+\s*:\s*0\s*\]\s*)?\w*(?i:key|secret|seed)\w*\s*=\s*\d{2,3}'h[0-9A-Fa-f_]{16,}
vhdl rc (?i)\bconstant\s+\w*(?:key|secret|seed)\w*\s*:[^:=]*:=\s*x"
c,cpp rc \b(?:static\s+)?const\s+(?:unsigned\s+char|uint8_t)\s+\w*(?i:key|secret)\w*\s*\[[^\]]*\]\s*=\s*\{\s*0x
bad: localparam [127:0] ROOT_KEY = 128'h2b7e151628aed2a6abf7158809cf4f3c;
good: wire [127:0] root_key = otp_root_key;

@ hdl-opcode-decode-no-default lang=verilog precision=low
verilog rc (?s)\bcase\s*\(\s*\w*(?:opcode|funct|op)\w*\s*\)(?:(?!\bdefault\b|\bendcase\b).)*\bendcase\b
bad: case (opcode) 7'h33: alu = 1; 7'h13: alu = 2; endcase
good: case (opcode) 7'h33: alu = 1; 7'h13: alu = 2; default: illegal_insn = 1'b1; endcase

@ immutable-data-writable lang=verilog
verilog rc \bif\s*\(\s*we\w*[^)]*\)\s*\w*(?:rom|boot|devid|device_id|otp|fuse|immutable)\w*\s*<=\s*wdata
c,cpp rc (?m)^(?!\s*const\b)\s*(?:static\s+)?(?:unsigned\s+char|uint8_t)\s+\w*(?i:boot_image|device_id|devid|pubkey|public_key)\w*\s*\[[^\]]*\]\s*=
bad: if (we && addr==DEVID_A) devid <= wdata;
good: assign devid = DEVID_CONST;

@ hdl-mutable-measurement-reg lang=verilog
verilog rc \bif\s*\(\s*we\w*[^)]*\)\s*\w*(?:pcr|measure|attest|boot_hash)\w*\s*<=\s*wdata
bad: if (we && addr==PCR0) pcr0 <= wdata;
good: if (extend && addr==PCR0) pcr0 <= sha_out;

@ hdl-id-decode-default-allow lang=verilog
verilog rc (?s)\bcase\s*\(\s*\w*(?:sai|src_id|master_id|agent)\w*\s*\).*?\bdefault\s*:\s*\w*(?:ok|allow|grant|priv)\w*\s*(?:<=|=)\s*1
bad: case (sai) CPU: ok=1; default: ok=1; endcase
good: case (sai) CPU: ok=1; default: ok=0; endcase

@ same-key-debug-release lang=groovy
groovy re (?s)\brelease\s*\{[^}]*storeFile\s+file\s*\(\s*['"]([^'"]+)['"]\s*\)[^}]*\}\s*debug\s*\{[^}]*storeFile\s+file\s*\(\s*['"]\1['"]
groovy re (?s)\bdebug\s*\{[^}]*storeFile\s+file\s*\(\s*['"]([^'"]+)['"]\s*\)[^}]*\}\s*release\s*\{[^}]*storeFile\s+file\s*\(\s*['"]\1['"]
bad: release { storeFile file('k.jks') } debug { storeFile file('k.jks') }
good: release { storeFile file('release.jks') } debug { storeFile file('debug.jks') }

@ hdl-id-conversion-lossy lang=verilog precision=low
verilog rc \bassign\s+\w*(?:sai|prot|user|id)\w*\s*=\s*\w*(?:master_id|sai|src_id)\w*\s*\[\s*[0-3]\s*:\s*0\s*\]
bad: assign axi_sai = ahb_master_id[1:0];
good: assign axi_sai = sai_map(ahb_master_id);

@ hdl-unprotected-alternate-write lang=verilog
verilog rc \bif\s*\(\s*(?:jtag|dbg|test|scan|dma|shadow)\w*we\w*\s*\)\s*\w*(?:lock|key)\w*\s*<=
bad: if (jtag_we) key_lock <= jtag_wdata;
good: if (jtag_we && !key_lock) key_lock <= jtag_wdata;

@ secret-indexed-lookup lang=c precision=low
c,cpp rc \b\w*(?:sbox|SBOX|table|T\d?)\w*\s*\[[^;\]]*?(?:\[[^\]]*\][^;\]]*?)*\b\w*(?i:key|secret)\w*\s*\[
bad: y = sbox[pt[i] ^ key[i]];
good: y = bitsliced_sbox(pt[i] ^ key[i]);

@ incomplete-secret-wipe lang=c
c,cpp rc (?s)\b(?:uint8_t|unsigned\s+char|char)\s*\*\s*(\w*(?i:key|secret)\w*)\b.{0,300}?\b(?:memset|explicit_bzero)\s*\(\s*\1\s*,\s*(?:0\s*,\s*)?sizeof\s*\(\s*\1\s*\)
bad: void wipe(uint8_t *key) { memset(key, 0, sizeof(key)); }
good: void wipe(uint8_t *key, size_t n) { explicit_bzero(key, n); }

@ hdl-no-source-id lang=verilog precision=low
verilog rc \bmodule\s+\w*(?:fw|firewall|prot|mpu|pmp)\w*\s*\((?:(?!sai|_id|prot|user)[^)])*\)\s*;
bad: module fw(input [31:0] addr, input we, output ok);¶endmodule
good: module fw(input [31:0] addr, input we, input [3:0] sai, output ok);¶endmodule

@ restore-without-integrity lang=verilog precision=low
verilog rc \bif\s*\(\s*\w*(?:resume|restore|wake)\w*\s*\)\s*\w+\s*<=\s*\w*(?:retention|saved|save)\w* !! \b(?:crc|mac|hash)\w*_ok\b
bad: if (resume) cfg <= retention_cfg;
good: if (resume && crc_ok) cfg <= retention_cfg;

@ hdl-firewall-partial-address lang=verilog precision=low
verilog rc \bassign\s+\w*hit\w*\s*=\s*\(\s*addr\s*\[\s*(?:[12]?\d|30)\s*:\s*\d+\s*\]\s*==\s*\w*(?:PROT|SEC)\w*
bad: assign hit = (addr[15:12] == PROT_BASE);
good: assign hit = (addr[31:12] == PROT_BASE[31:12]);

@ hdl-runtime-debug-enable lang=verilog
verilog rc \bif\s*\(\s*we\w*[^)]*\)\s*\w*(?:dbg_en|jtag_en|test_mode|scan_en|dft_)\w*\s*<=\s*wdata
verilog rc \bassign\s+\w*(?:jtag_en|dbg_en|debug_en)\w*\s*=\s*1'b1\s*;
bad: if (we && addr==DBG) dbg_en <= wdata[0];
good: assign dbg_en = lc_state_is_dev;

@ hdl-bus-master-enable-default lang=verilog
verilog rc \bif\s*\(\s*!\s*rst\w*\s*\)\s*\w*(?:bme|bus_master_en|master_en)\w*\s*<=\s*1'b1
bad: if(!rst_n) bme <= 1'b1;
good: if(!rst_n) bme <= 1'b0;

@ hdl-address-range-overlap lang=c precision=low
c,cpp re (?s)#define\s+\w*SEC\w*_BASE\s+(0x[0-9A-Fa-f]+).*?#define\s+\w*SEC\w*_(?:LIM|LIMIT)\s+(0x[0-9A-Fa-f]+).*?#define\s+\w*PUB\w*_BASE\s+0x1[89A-Fa-f]
verilog re \bSEC_BASE\s*=\s*\d*'?h?1000\b[\s\S]*?\bPUB_BASE\s*=\s*\d*'?h?18
bad: #define SEC_BASE 0x1000¶#define SEC_LIMIT 0x1FFF¶#define PUB_BASE 0x1800
good: #define SEC_BASE 0x1000¶#define SEC_LIMIT 0x1FFF¶#define PUB_BASE 0x2000

@ hdl-bridge-drops-security-attr lang=verilog
verilog rc \bassign\s+m_\w*(?:awprot|arprot|hprot|sai|user)\s*=\s*\d+'[bh]\d+\s*;
bad: assign m_axi_awprot = 3'b000;
good: assign m_axi_awprot = s_ahb_hprot_to_axi;

@ hdl-bus-prot-tied-constant lang=verilog
verilog rc \bassign\s+s_\w*(?:awprot|arprot|hprot)\s*=\s*\d+'[bh]\d+\s*;
bad: assign s_axi_arprot = 3'b010;
good: assign s_axi_arprot = cpu_arprot;

@ svn-rollback-allowed lang=verilog
verilog rc \bif\s*\(\s*we\w*(?![^)]*>=)[^)]*\)\s*\w*(?:svn|sec_ver|rollback)\w*\s*<=\s*wdata
c,cpp rc \bif\s*\(\s*\w*(?:new_)?(?:svn|version)\w*\s*!=\s*\w*(?:svn|version)\w*\s*\)
bad: if (we && addr==SVN) svn <= wdata;
good: if (we && addr==SVN && wdata >= svn) svn <= wdata;

@ hdl-noc-no-isolation lang=verilog precision=low
verilog rc \bif\s*\(\s*req\s*\[\s*0\s*\]\s*\)\s*gnt\s*=\s*\d+\s*;\s*else\s+if\s*\(\s*req\s*\[\s*1\s*\]\s*\) !! \b(?:credit|rr_ptr|round_robin|fair)\w*
bad: if (req[0]) gnt=1; else if (req[1]) gnt=2;
good: if (req[rr_ptr]) gnt=rr_ptr; else if (req[~rr_ptr]) gnt=~rr_ptr;

@ hdl-error-injection-unprotected lang=verilog
verilog rc \bif\s*\(\s*we\w*(?![^)]*(?:priv|lock))[^)]*\)\s*\w*(?:err_inj|inject|ecc_inject|fault_inj)\w*\s*<=
bad: if (we && addr==INJ) ecc_inject <= wdata;
good: if (we && addr==INJ && priv_ok) ecc_inject <= wdata;

@ thermal-protection-disabled lang=bash precision=low
bash re \becho\s+["']?disabled["']?\s*>\s*/sys/class/thermal/
c,cpp re \"/sys/class/thermal/[^"]*/mode\"[^;]*\"disabled\"
bad: echo disabled > /sys/class/thermal/thermal_zone0/mode
good: cat /sys/class/thermal/thermal_zone0/temp

@ default-crypto-key
r re \bSys\.getenv\s*\(\s*["']\w*(?i:key|secret)\w*["']\s*,\s*(?:unset\s*=\s*)?["'][^"']+["']
python re \bos\.(?:getenv|environ\.get)\s*\(\s*["']\w*(?i:key|secret)\w*["']\s*,\s*["'][^"']+["']
javascript,typescript re \bprocess\.env\.\w*(?i:key|secret)\w*\s*\|\|\s*["'][^"']+["']
go re \bos\.Getenv\s*\(\s*"\w*(?i:KEY|SECRET)\w*"\s*\)\s*;\s*if\s+\w+\s*==\s*""\s*\{\s*\w+\s*=\s*"
bad: key <- Sys.getenv("APP_KEY", unset = "0123456789abcdef")
good: key <- Sys.getenv("APP_KEY"); if (!nzchar(key)) stop("APP_KEY is not set")

@ broken-crypto-algorithm lang=python
python rc \bhashlib\.(?:md5|sha1)\s*\(
python rc \bCrypto\.Cipher\.(?:DES|ARC4|Blowfish)\b|\bfrom\s+Crypto\.Cipher\s+import\s+(?:DES|ARC4)\b
java re \b(?:MessageDigest|Cipher)\.getInstance\s*\(\s*"(?:MD5|SHA-?1|DES|DESede|RC4|[^"]*/ECB/[^"]*)"
c,cpp rc \b(?:MD5_\w+|SHA1_\w+|DES_\w+|RC4\w*|EVP_md5|EVP_sha1|EVP_des_\w+|EVP_rc4)\s*\(
javascript,typescript re \bcreateHash\s*\(\s*["'](?:md5|sha1)["']
go rc \b(?:md5|sha1|des|rc4)\.(?:New|Sum)\w*\s*\(
verilog rc \b\w*(?:des|md5|sha1)_(?:core|top)\b
bad: h = hashlib.md5(data).hexdigest()
good: h = hashlib.sha256(data).hexdigest()

@ hdl-shared-resource-no-isolation lang=verilog precision=low
verilog rc \bassign\s+sel_\w*(?:sh|shared)\w*\s*=\s*\(\s*h?addr\s*\[[^\]]*\]\s*==\s*[^)]*\)\s*; !! \b\w*(?:prot|sai|secure|ns|priv)\w*\b
bad: assign sel_shmem = (haddr[31:16] == 16'h4000);
good: assign sel_shmem = (haddr[31:16] == 16'h4000) && hprot_secure;

@ hdl-dma-enabled-at-reset lang=verilog
verilog rc \bif\s*\(\s*!\s*rst\w*\s*\)\s*\w*(?:dma\w*_en|bm_en|busmaster|dma_enable)\w*\s*<=\s*1'b1
bad: if (!rst_n) dma_en <= 1'b1;
good: if (!rst_n) dma_en <= 1'b0;

@ hdl-duplicate-ip-identifier lang=verilog
verilog rc \.\s*\w*(?:_sai|_id|master_id|srcid)\s*\(\s*(\d+'h[0-9A-Fa-f]+)\s*\)[\s\S]*?\.\s*\w*(?:_sai|_id|master_id|srcid)\s*\(\s*\1\s*\)
bad: u_dma dma(.m_sai(8'h01)); u_cpu cpu(.m_sai(8'h01));
good: u_dma dma(.m_sai(8'h02)); u_cpu cpu(.m_sai(8'h01));

@ hdl-core-before-fabric-acl lang=verilog precision=low
verilog rc \bassign\s+\w*(?:core_rst|cpu\d*_rst_n|pwr_en)\w*\s*=\s*\w+\s*; !! \b\w*(?:fabric_acl|fw_ready|acl_locked|rot_done)\w*
bad: assign cpu1_rst_n = por_n;
good: assign cpu1_rst_n = por_n & acl_locked;

@ hdl-writable-reserved-bits lang=verilog precision=low
verilog raw (?m)^\s*\w+\s*<=\s*p?wdata\s*;\s*//[^\n]*\breserved\b
bad: ctrl_q <= pwdata; // bits [31:8] reserved
good: ctrl_q[7:0] <= pwdata[7:0]; // bits [31:8] reserved

@ hdl-insecure-reset-default lang=verilog
verilog rc \bif\s*\(\s*!\s*rst\w*\s*\)\s*\w*(?:debug_en|jtag_en|jtag_unlock|test_mode|dbg_unlock)\w*\s*<=\s*1'b1
verilog rc \bif\s*\(\s*!\s*rst\w*\s*\)\s*\w*(?:secure|lock|prot_en)\w*\s*<=\s*1'b0 && \bmodule\b
verilog rc \bparameter\s+(?:SECURE_MODE\s*=\s*0|DEBUG\w*\s*=\s*1)\b
bad: if (!rst_n) jtag_unlock <= 1'b1;
good: if (!rst_n) jtag_unlock <= 1'b0;

@ hdl-coarse-lock-region lang=verilog precision=low
verilog rc \bwr_ok\s*=\s*!\s*\(\s*\w*lock\w*\s*&&\s*addr\s*\[\s*\d+\s*:\s*(?:[3-9]|\d{2})\s*\]\s*==
bad: wr_ok = !(lock && addr[11:8] == 4'h1);
good: wr_ok = !(lock && addr[11:2] == KEY_REG_IDX);

@ hdl-write-once-race lang=verilog precision=low
verilog rc \bif\s*\(\s*we\w*\s*&&\s*!\s*\w*(?:wo|written|done)\w*\s*\) !! \b\w*(?:sai|prot)\w*\b
bad: if (we && !wo_done) begin cfg <= wdata; wo_done <= 1; end
good: if (we && !wo_done && req_sai == FW_SAI) begin cfg <= wdata; wo_done <= 1; end

@ hdl-write-once-clearable lang=verilog
verilog rc \bif\s*\(\s*we\w*\s*\)\s*\w*(?:lock|_wo|sticky|fuse)\w*\s*<=\s*p?wdata
bad: if (we) lock <= wdata[0];
good: if (we) lock <= lock | wdata[0];

@ hdl-secret-not-zeroized lang=verilog precision=low
verilog rc \balways(?:_ff)?\s*@\s*\(\s*posedge\s+clk\s*\)\s*if\s*\(\s*\w+\s*\)\s*\w*(?:key|secret|seed|otp|pwd)\w*\s*<= !! (?:key|secret|seed)\w*\s*<=\s*(?:'0|\d+'[hb]0+)\b
bad: always_ff @(posedge clk) if (load) key_q <= key_i;
good: always_ff @(posedge clk) if (clear) key_q <= '0; else if (load) key_q <= key_i;

@ homegrown-crypto-primitive lang=c precision=low
c,cpp,verilog rc (?i)\b(?:sbox|s_box)\w*\s*\[\s*256\s*\]\s*=\s*\{\s*0x63\s*,\s*0x7c\s*,\s*0x77
c,cpp rc (?i)\b0x428a2f98\b
bad: static const uint8_t sbox[256] = {0x63, 0x7c, 0x77, 0x7b};
good: #include <openssl/evp.h>

@ predictable-rng-design lang=verilog
verilog rc \bassign\s+\w*(?:key|nonce|iv|challenge|rand)\w*\s*=\s*\w*lfsr\w*\s*;
c,cpp rc \b\w*(?i:key|nonce|token|iv)\w*\s*\[[^\]]*\]\s*=\s*(?:rand|random)\s*\(\s*\)
bad: assign nonce = lfsr_q;
good: assign nonce = trng_q;

@ hdl-debug-exposes-asset lang=verilog
verilog rc \bassign\s+\w*(?:tdo|dbg_rdata|scan_out)\w*\s*=\s*\w*(?:dbg|debug|jtag)\w*\s*\?\s*\w*(?:key|secret|fuse)\w* !! \b\w*(?:lc_state|dbg_auth|unlock)\w*
bad: assign dbg_rdata = dbg_en ? key_q : 32'h0;
good: assign dbg_rdata = (dbg_en && dbg_auth) ? status_q : 32'h0;

@ hdl-fsm-unsafe lang=verilog
verilog rc (?s)\bcase\s*\(\s*\w*state\w*\s*\)(?:(?!\bdefault\b|\bendcase\b).)*\bendcase\b
verilog rc \bdefault\s*:\s*\w*state\w*\s*(?:<=|=)\s*\w*state\w*\s*;
bad: case (state) IDLE: state <= RUN; RUN: state <= IDLE; endcase
good: case (state) IDLE: state <= RUN; RUN: state <= IDLE; default: state <= IDLE; endcase

@ hdl-mirror-divergence lang=verilog precision=low
verilog rc \bif\s*\(\s*(\w+)\s*\)\s*(\w+)\s*<=\s*\w+\s*;\s*if\s*\(\s*(?!\1\b)\w+\s*\)\s*\2_(?:mirror|shadow|copy)\s*<=
bad: if (we_a) cfg <= wdata; if (we_b) cfg_mirror <= wdata;
good: if (we_a) begin cfg <= wdata; cfg_mirror <= wdata; end

@ write-and-execute-mapping lang=c
c,cpp,rust,go rc \bPROT_WRITE\s*\|\s*PROT_EXEC\b|\bPROT_EXEC\s*\|\s*PROT_WRITE\b|\bPROT_READ\s*\|\s*PROT_WRITE\s*\|\s*PROT_EXEC\b|\bPAGE_EXECUTE_READWRITE\b
make,text re -z\s*execstack\b|--no-nx\b
bad: mmap(NULL, n, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANON, -1, 0);
good: p = mmap(NULL, n, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0); mprotect(p, n, PROT_READ|PROT_EXEC);

@ hdl-alias-bypasses-protection lang=verilog precision=low
verilog rc \bsel\w*\s*=\s*\(\s*addr\s*\[\s*15\s*:\s*\d+\s*\][^;]*;\s*\w*prot\w*\s*=\s*\(\s*addr\s*\[\s*31\s*:
bad: sel = (addr[15:12] == 4'h2); prot_hit = (addr[31:12] == 20'h40002);
good: sel = (addr[31:12] == 20'h40002); prot_hit = (addr[31:12] == 20'h40002);

@ hdl-token-reg-unprotected lang=verilog
verilog rc \bif\s*\(\s*we\w*\s*&&\s*addr\s*==\s*\w+\s*\)\s*\w*(?:sai|token|policy|wac|rac)\w*\s*<=\s*p?wdata
bad: if (we && addr == ADDR_SAI) dma_sai <= wdata;
good: if (we && addr == ADDR_SAI && req_sai == TRUSTED_SAI) dma_sai <= wdata;

@ overlapping-protected-ranges lang=c precision=low
c,cpp rc \{\s*0x20000000\s*,\s*64K\s*,\s*RW\s*\}\s*,\s*\{\s*0x2000[0-9A-Fa-f]{4}\s*,
c,cpp rc \{\s*(0x[0-9A-Fa-f]+)\s*,[^}]*\}\s*,\s*\{\s*\1\s*,
bad: {0x20000000, 64K, RW}, {0x20008000, 4K, RO}
good: {0x20000000, 32K, RW}, {0x20008000, 4K, RO}

@ non-release-config lang=verilog
verilog raw (?m)^\s*`define\s+\w*(?:DEBUG|SIM|TEST|FPGA_DEBUG)\w*\b
yaml re \bCMAKE_BUILD_TYPE\s*[:=]\s*Debug\b
dockerfile re -DCMAKE_BUILD_TYPE=Debug\b
bad: `define DEBUG_UNLOCK 1
good: `define CLK_DIV 4

@ hdl-secrets-kept-across-state-change lang=verilog precision=low
verilog rc \bif\s*\(\s*\w*(?:enter_dbg|pwr_down|sleep)\w*\s*\)\s*state\s*<=\s*\w+\s*; !! (?:key|secret|otp)\w*\s*<=\s*(?:'0|\d+'[hb]0+)
bad: if (enter_dbg) state <= DBG;
good: if (enter_dbg) begin state <= DBG; key_q <= '0; end

@ hdl-shared-unlock-credential lang=verilog
verilog rc \b(?:localparam|parameter)\s+(?:logic\s+)?(?:\[[^\]]*\]\s*)?\w*(?:UNLOCK|DBG_KEY|LC_TOKEN|JTAG_PW)\w*\s*=\s*\d+'h
c,cpp rc \bconst\s+\w+\s+\w*(?i:unlock|dbg_key|lc_token)\w*\s*(?:\[[^\]]*\])?\s*=
bad: localparam logic [127:0] DBG_UNLOCK = 128'hDEADBEEFDEADBEEFDEADBEEFDEADBEEF;
good: wire [127:0] dbg_unlock = otp_dbg_unlock_hash;

@ hdl-crypto-before-ready lang=verilog precision=low
verilog rc \bassign\s+\w*(?:aes|sha|kdf|hmac)\w*_(?:start|go|en)\s*=\s*[^;]*; !! \b\w*(?:rng_ready|trng_valid|key_valid|entropy_ok|selftest_pass)\b
bad: assign aes_start = cmd_go;
good: assign aes_start = cmd_go && key_valid && entropy_ok;

@ hdl-access-after-asset lang=verilog precision=low
verilog rc \brdata\w*\s*<=\s*mem\s*\[\s*\w+\s*\]\s*;\s*if\s*\(\s*!\s*\w*(?:acc|access|grant)\w*\s*\)
bad: rdata_q <= mem[addr]; if (!acc_ok) err <= 1;
good: if (acc_ok) rdata_q <= mem[addr]; else err <= 1;

@ hdl-debug-chain-granularity lang=verilog precision=low
verilog rc \bassign\s+\w*sec\w*_tdi\s*=\s*\w*open\w*_tdo\s*;
bad: assign tap_sec_tdi = tap_open_tdo;
good: assign tap_sec_tdi = sec_unlocked ? tap_open_tdo : 1'b0;

@ hdl-race-condition lang=verilog
verilog rc (?s)\balways(?:_ff)?\s*@\s*\(\s*(?:posedge|negedge)\b[^)]*\)\s*begin(?:(?!\bend\b).)*?\b\w+\s*=(?!=)
bad: always @(posedge clk) begin a = b; c = a; end
good: always @(posedge clk) begin a <= b; c <= a; end

@ hdl-rom-unpatchable lang=verilog precision=low
verilog rc \bassign\s+\w+\s*=\s*rom\s*\[\s*\w+\s*\]\s*; !! \b\w*(?:patch|remap|override)\w*
bad: assign instr = rom[pc];
good: assign instr = patch_hit ? patch_ram[patch_idx] : rom[pc];

@ hdl-parametric-no-write-protect lang=verilog
verilog rc \bif\s*\(\s*we\w*\s*&&\s*addr\s*==\s*\w+\s*\)\s*\w*(?:thresh|trim|calib|limit|temp_max)\w*\s*<=
bad: if (we && addr == THR) temp_thresh <= wdata;
good: if (we && addr == THR && !thr_lock) temp_thresh <= wdata;

@ hdl-alert-maskable lang=verilog precision=low
verilog rc \bassign\s+\w*(?:alert|err_o|tamper)\w*\s*=\s*\w+\s*&\s*~\s*\w*mask\w*\s*; !! \b\w*mask\w*_lock\b
bad: assign alert_o = alert_q & ~alert_mask_q;
good: assign alert_o = alert_q & ~(alert_mask_q & {32{~mask_lock}});¶wire alert_mask_lock = mask_lock;

@ hdl-trace-ungated lang=verilog precision=low
verilog rc \bassign\s+\w*(?:trace|etm|itm|tpiu)\w*\s*=\s*\w*(?:trace|etm|itm)\w*\s*; !! \b\w*(?:dbg_auth|secure|ns)\w*
bad: assign trace_o = trace_q;
good: assign trace_o = dbg_auth ? trace_q : '0;

@ single-point-security-decision lang=c precision=low
c,cpp rc \bif\s*\(\s*\w*(?i:sig_ok|verified|auth_ok|boot_ok)\w*\s*\)\s*\w*(?i:boot|unlock|grant)\w*\s*\(
verilog rc \bassign\s+\w*unlock\w*\s*=\s*\w*(?:auth_ok|secure_boot_pass)\w*\s*;
bad: if (sig_ok) boot();
good: if (sig_ok == SIG_OK_MAGIC && sig_ok_shadow == SIG_OK_MAGIC_INV) boot();

@ hdl-predictor-not-isolated lang=verilog precision=low
verilog rc \bassign\s+\w*(?:btb|bht|ras|pred)\w*_idx\s*=\s*pc\s*\[[^\]]*\]\s*;
bad: assign btb_idx = pc[11:2];
good: assign btb_idx = pc[11:2] ^ {asid, priv};

@ silent-dropped-hw-op lang=verilog
verilog rc \bassign\s+(?:pslverr|hresp|bresp|rresp)\s*=\s*(?:1'b0|2'b00|OKAY)\s*;
bad: assign pslverr = 1'b0; always @(posedge clk) if (we && !lock) reg_q <= pwdata;
good: assign pslverr = we && lock; always @(posedge clk) if (we && !lock) reg_q <= pwdata;

@ hdl-crypto-intermediate-out lang=verilog
verilog rc \bassign\s+\w*(?:data_o|ct|digest_o|result)\w*\s*=\s*\w*state\w*\s*;
bad: assign data_o = state_q;
good: assign data_o = done_q ? state_q : '0;

@ hdl-sim-synth-mismatch lang=verilog
verilog rc \balways\s*@\s*\(\s*(\w+)\s*\)\s*\w+\s*=\s*\1\s*[&|^+]\s*(?!\1\b)\w+
verilog rc \bcasex\b|\b(?:full_case|parallel_case)\b
bad: always @(a) y = a & b;
good: always @(*) y = a & b;

@ hdl-write-before-data lang=verilog precision=low
verilog rc \bif\s*\(\s*awvalid\s*&&\s*awready\s*\)\s*begin\s*mem\s*\[[^\]]*\]\s*<=\s*wdata !! \bwvalid\b
bad: if (awvalid && awready) begin mem[awaddr] <= wdata; bvalid <= 1; end
good: if (awvalid && awready && wvalid && wready) begin mem[awaddr] <= wdata; bvalid <= 1; end
