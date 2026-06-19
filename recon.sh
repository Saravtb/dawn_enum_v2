#!/usr/bin/env bash
# ============================================================
# recon-orchestrator — script de enumeração para labs/CTF
# ------------------------------------------------------------
# Orquestra ferramentas padrão de reconhecimento (nmap, gobuster,
# nikto, enum4linux-ng, smbclient, rpcclient, smbmap) contra um
# único host, organizando as saídas com timestamp e tornando a
# coleta resumível e tolerante a falhas.
#
# Pensado para serviços comuns em labs: HTTP (Apache), SMB (Samba)
# e MySQL/MariaDB. Os blocos detectam a ausência de cada ferramenta
# e seguem em frente.
#
# CARACTERÍSTICAS:
#   - timeout em TODA etapa que costuma travar (nada trava pra sempre)
#   - resumível: pula etapas cujo arquivo de saída já existe e tem conteúdo
#   - tolerante a falhas: uma etapa quebrada não derruba as seguintes
#   - enum4linux-ng com timeout + fallback p/ enum4linux
#   - modos: quick (rápido) | full (completo, default)
#   - Ctrl+C pula a etapa atual em vez de matar o script
#   - resumo final lista artefatos gerados e arquivos vazios
#
# USO:
#   sudo bash recon.sh <IP_DO_ALVO>           # modo full (default)
#   sudo bash recon.sh 10.10.10.10
#   MODE=quick sudo bash recon.sh <IP>        # pula full-port e nikto
#   OUT=./enum_existente sudo bash recon.sh <IP>   # retoma uma pasta
#
# DEPENDÊNCIAS (Kali/Parrot já trazem a maioria):
#   nmap curl gobuster nikto whatweb enum4linux-ng
#   smbclient rpcclient smbmap nmblookup mariadb-client
#
# ============================================================
#  AVISO LEGAL / USO AUTORIZADO
#  Esta ferramenta destina-se EXCLUSIVAMENTE a testes em sistemas
#  próprios ou para os quais você tenha autorização explícita por
#  escrito (labs, CTFs, pentests contratados). Varrer ou enumerar
#  sistemas de terceiros sem permissão é ilegal na maioria das
#  jurisdições. O autor não se responsabiliza por uso indevido.
# ============================================================
# Licença: MIT (sinta-se livre para adaptar)
# ============================================================

if [[ -z "$1" && -z "$TARGET" ]]; then
    echo "Uso: sudo bash $0 <IP_DO_ALVO>"
    echo "Ex.: sudo bash $0 192.168.56.104"
    exit 1
fi

TARGET="${1:-$TARGET}"
HOSTNAME_T="${HOSTNAME_T:-target}"   # rótulo opcional; exporte HOSTNAME_T= se quiser
MODE="${MODE:-full}"          # full | quick
TS="$(date +%Y%m%d_%H%M%S)"
OUT="${OUT:-./enum_${TARGET//./_}_${TS}}"   # se exportar OUT=, retoma a pasta existente
mkdir -p "$OUT"
LOG="$OUT/00_log.txt"
BASE="http://$TARGET"

# Timeouts (segundos) — ajuste se sua rede for lenta
T_FAST=120        # etapas curtas (curl, nmblookup, rpcclient...)
T_MED=600         # nmap deep, gobuster, smb
T_LONG=1800       # nmap vuln, nikto, full-port

# Cores
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; NC='\033[0m'
log() { echo -e "${B}[$(date '+%H:%M:%S')]${NC} $1" | tee -a "$LOG"; }
ok()  { echo -e "${G}[+]${NC} $1" | tee -a "$LOG"; }
warn(){ echo -e "${Y}[!]${NC} $1" | tee -a "$LOG"; }
err() { echo -e "${R}[-]${NC} $1" | tee -a "$LOG"; }
sep() { echo -e "\n${Y}══════════════════════════════════════════${NC}" | tee -a "$LOG"
        echo -e "${Y}  $1${NC}" | tee -a "$LOG"
        echo -e "${Y}══════════════════════════════════════════${NC}\n" | tee -a "$LOG"; }

# ------------------------------------------------------------
# Helpers de robustez
# ------------------------------------------------------------

# done_already <arquivo> -> 0 se já existe e NÃO está vazio (pula a etapa)
done_already() {
    if [[ -s "$1" ]]; then
        ok "JÁ EXISTE (pulando): $(basename "$1")"
        return 0
    fi
    return 1
}

# need <ferramenta> -> 0 se existe; senão avisa e retorna 1
need() {
    if command -v "$1" &>/dev/null; then return 0; fi
    warn "'$1' não encontrado — pulando (instale: apt install $1)"
    return 1
}

# run <timeout_s> <arquivo_saida> -- <comando...>
# roda o comando com timeout, salva stdout+stderr no arquivo e ecoa no log.
run() {
    local to="$1"; local outfile="$2"; shift 2
    [[ "$1" == "--" ]] && shift
    log "→ (timeout ${to}s) $*"
    # script -q evita problemas de buffering em algumas ferramentas; usamos timeout direto.
    if timeout --foreground "$to" bash -c "$*" >"$outfile" 2>&1; then
        ok "OK: $(basename "$outfile")"
    else
        local rc=$?
        if [[ $rc -eq 124 ]]; then
            warn "TIMEOUT (${to}s) — saída parcial salva em $(basename "$outfile")"
        else
            warn "saiu com código $rc — saída parcial em $(basename "$outfile")"
        fi
    fi
}

# Ctrl+C pula a etapa atual (mata o filho), mas não o script todo
trap 'echo; warn "Ctrl+C — pulando etapa atual..."' INT

echo "============================================================" | tee "$LOG"
echo " DAWN ENUM v2 | Alvo: $TARGET | Modo: $MODE | Início: $(date)" | tee -a "$LOG"
echo " Saída: $OUT" | tee -a "$LOG"
echo "============================================================" | tee -a "$LOG"

# ============================================================
# BLOCO 1 — NMAP
# ============================================================
sep "BLOCO 1 — NMAP"
if need nmap; then
    NSE="banner,http-title,http-server-header,http-methods,http-robots.txt,http-auth-finder,smb-os-discovery,smb-security-mode,smb2-security-mode,smb-enum-shares,smb-enum-users,smb-enum-domains,smb-vuln-ms17-010,smb-vuln-ms08-067,smb-vuln-cve2009-3103,mysql-info,mysql-empty-password,mysql-enum"

    F="$OUT/01_nmap_deep.txt"
    done_already "$F" || run "$T_MED" "$F" -- \
        "nmap -sV -sC -O -p 80,139,445,3306 --script='$NSE' '$TARGET' -oN '$F.nmap'"
    [[ -s "$F.nmap" ]] && mv -f "$F.nmap" "$F" 2>/dev/null

    F="$OUT/01_nmap_vuln.txt"
    done_already "$F" || run "$T_LONG" "$F" -- \
        "nmap --script vuln -p 80,139,445,3306 '$TARGET'"

    if [[ "$MODE" == "full" ]]; then
        F="$OUT/01_nmap_allports.txt"
        done_already "$F" || run "$T_LONG" "$F" -- \
            "nmap -sS -p- -T4 --open '$TARGET'"
    else
        warn "MODE=quick: pulando full-port scan (-p-)"
    fi
fi
ok "BLOCO 1 concluído."

# ============================================================
# BLOCO 2 — HTTP (Apache 2.4.38 — porta 80)
# ============================================================
sep "BLOCO 2 — HTTP | porta 80"
if need curl; then
    F="$OUT/02_http_headers.txt"
    done_already "$F" || run "$T_FAST" "$F" -- "curl -sk -I '$BASE'"

    F="$OUT/02_http_index.html"
    done_already "$F" || run "$T_FAST" "$F" -- "curl -sk -L '$BASE'"
    grep -iE "title|meta|link|href|src|form|input|version|powered|login|admin|cms|wordpress|joomla|drupal" \
        "$OUT/02_http_index.html" >"$OUT/02_http_index_filtered.txt" 2>/dev/null

    F="$OUT/02_http_robots.txt"
    done_already "$F" || run "$T_FAST" "$F" -- "curl -sk '$BASE/robots.txt'"

    F="$OUT/02_http_probe.txt"
    if ! done_already "$F"; then
        log "→ probe de caminhos sensíveis..."
        PATHS=(
            "/.htaccess" "/.htpasswd" "/server-status" "/server-info"
            "/phpinfo.php" "/info.php" "/test.php"
            "/phpmyadmin" "/pma" "/mysql" "/adminer.php" "/db.php"
            "/wp-login.php" "/wp-admin" "/wp-config.php.bak"
            "/admin" "/administrator" "/login" "/panel" "/dashboard"
            "/backup" "/backup.zip" "/backup.tar.gz" "/db.sql" "/dump.sql"
            "/cgi-bin/" "/cgi-bin/test.cgi" "/cgi-bin/status"
            "/config.php" "/config.php.bak" "/configuration.php"
            "/upload" "/uploads" "/files" "/images"
            "/log" "/logs" "/error.log" "/access.log"
            "/DAWN" "/dawn" "/flag" "/flag.txt" "/user.txt" "/root.txt"
        )
        echo "=== Probe manual de caminhos ($(date '+%H:%M:%S')) ===" >"$F"
        for path in "${PATHS[@]}"; do
            CODE=$(timeout 10 curl -sk -o /dev/null -w "%{http_code}" "$BASE$path" 2>/dev/null)
            if [[ "$CODE" != "404" && "$CODE" != "000" && -n "$CODE" ]]; then
                ok "[$CODE] $BASE$path" | tee -a "$F"
            fi
        done
        ok "OK: 02_http_probe.txt"
    fi

    F="$OUT/02_whatweb.txt"
    if need whatweb; then done_already "$F" || run "$T_FAST" "$F" -- "whatweb -a 3 '$BASE'"; fi

    if [[ "$MODE" == "full" ]]; then
        F="$OUT/02_nikto.txt"
        if need nikto; then done_already "$F" || run "$T_LONG" "$F" -- "nikto -h '$BASE' -Format txt"; fi
    else
        warn "MODE=quick: pulando nikto"
    fi

    F="$OUT/02_gobuster.txt"
    if need gobuster; then
        if ! done_already "$F"; then
            for WL in \
                /usr/share/wordlists/dirb/common.txt \
                /usr/share/dirb/wordlists/common.txt \
                /usr/share/seclists/Discovery/Web-Content/common.txt; do
                [[ -f "$WL" ]] && { WORDLIST="$WL"; break; }
            done
            if [[ -n "$WORDLIST" ]]; then
                ok "wordlist: $WORDLIST"
                run "$T_MED" "$F" -- \
                    "gobuster dir -u '$BASE' -w '$WORDLIST' -x php,html,txt,bak,sql,conf,zip -t 40 --timeout 10s -b 404 --no-error"
            else
                warn "wordlist não encontrada (apt install wordlists seclists)"
            fi
        fi
    fi
fi
ok "BLOCO 2 concluído."

# ============================================================
# BLOCO 3 — SMB / NetBIOS (139 + 445)
# ============================================================
sep "BLOCO 3 — SMB | portas 139,445"

F="$OUT/03_netbios.txt"
if need nmblookup; then done_already "$F" || run "$T_FAST" "$F" -- "nmblookup -A '$TARGET'"; fi

# enum4linux-ng (moderno, mais rápido) com timeout; fallback p/ enum4linux
F="$OUT/03_enum4linux.txt"
if ! done_already "$F"; then
    if command -v enum4linux-ng &>/dev/null; then
        run "$T_MED" "$F" -- "enum4linux-ng -A '$TARGET'"
    elif command -v enum4linux &>/dev/null; then
        # -a sem -v: -v faz RID cycling que costuma travar; deixamos o timeout cuidar
        run "$T_MED" "$F" -- "enum4linux -a '$TARGET'"
    else
        warn "nenhum enum4linux disponível (apt install enum4linux-ng)"
    fi
fi

# smbclient: lista shares + tenta null session em shares comuns
F="$OUT/03_smb_shares.txt"
if need smbclient; then
    if ! done_already "$F"; then
        log "→ smbclient -L (lista de shares)..."
        timeout "$T_FAST" smbclient -L "//$TARGET/" -N >"$F" 2>&1
        echo -e "\n=== Tentativa de acesso null session ($(date '+%H:%M:%S')) ===" >>"$F"
        SHARES=(IPC$ ADMIN$ C$ NETLOGON SYSVOL "print$" Files Public Users Shares "$HOSTNAME_T")
        for share in "${SHARES[@]}"; do
            RESULT=$(timeout 30 smbclient "//$TARGET/$share" -N -c "ls" 2>&1)
            if ! echo "$RESULT" | grep -qiE "NT_STATUS_ACCESS_DENIED|NT_STATUS_BAD_NETWORK_NAME|failed"; then
                ok "SHARE ACESSÍVEL: $share" | tee -a "$F"
                echo "$RESULT" >>"$F"
            fi
        done
        ok "OK: 03_smb_shares.txt"
    fi
fi

# rpcclient via null session
F="$OUT/03_rpcclient.txt"
if need rpcclient; then
    if ! done_already "$F"; then
        : >"$F"
        for cmd in srvinfo enumdomusers enumdomgroups querydominfo lsaquery \
                   "lookupnames root" "lookupnames administrator" netshareenumall; do
            echo "=== [$(date '+%H:%M:%S')] $cmd ===" >>"$F"
            timeout 30 rpcclient -U "" -N "$TARGET" -c "$cmd" >>"$F" 2>&1
        done
        ok "OK: 03_rpcclient.txt"
    fi
fi

# smbmap
F="$OUT/03_smbmap.txt"
if need smbmap; then
    if ! done_already "$F"; then
        run "$T_FAST" "$F" -- "smbmap -H '$TARGET' -u '' -p ''"
    fi
fi
ok "BLOCO 3 concluído."

# ============================================================
# BLOCO 4 — MariaDB (porta 3306)
# ============================================================
sep "BLOCO 4 — MariaDB | porta 3306"

F="$OUT/04_mysql_nmap.txt"
if need nmap; then
    done_already "$F" || run "$T_MED" "$F" -- \
        "nmap --script 'mysql-info,mysql-empty-password,mysql-enum,mysql-databases,mysql-users,mysql-vuln*' -p 3306 '$TARGET'"
fi

F="$OUT/04_mysql_access.txt"
if ! done_already "$F"; then
    MYSQL_CMD=""
    command -v mariadb &>/dev/null && MYSQL_CMD="mariadb"
    [[ -z "$MYSQL_CMD" ]] && command -v mysql &>/dev/null && MYSQL_CMD="mysql"
    if [[ -n "$MYSQL_CMD" ]]; then
        : >"$F"
        CREDS=("root:" "root:root" "root:toor" "root:password" "root:mysql"
               "admin:admin" "admin:password" "dawn:dawn" "user:user"
               "mysql:mysql" "db:db")
        for cred in "${CREDS[@]}"; do
            U="${cred%%:*}"; P="${cred##*:}"
            if [[ -z "$P" ]]; then
                RESULT=$(timeout 15 "$MYSQL_CMD" -h "$TARGET" -u "$U" --connect-timeout=5 \
                    -e "SHOW DATABASES; SELECT user,host,authentication_string FROM mysql.user;" 2>&1)
            else
                RESULT=$(timeout 15 "$MYSQL_CMD" -h "$TARGET" -u "$U" -p"$P" --connect-timeout=5 \
                    -e "SHOW DATABASES; SELECT user,host,authentication_string FROM mysql.user;" 2>&1)
            fi
            if ! echo "$RESULT" | grep -qiE "ERROR|denied|refused|failed|can't connect"; then
                ok "LOGIN OK: $U / '$P'" | tee -a "$F"
                echo "$RESULT" >>"$F"
            else
                echo "[-] Falhou: $U / '$P'" >>"$F"
            fi
        done
        ok "OK: 04_mysql_access.txt"
    else
        warn "cliente mysql/mariadb ausente (apt install mariadb-client) — use 04_mysql_nmap.txt"
    fi
fi
ok "BLOCO 4 concluído."

# ============================================================
# BLOCO 5 — CVE correlação
# ============================================================
sep "BLOCO 5 — CVEs"
F="$OUT/05_cve_correlacao.txt"
if ! done_already "$F"; then
cat > "$F" << 'CVES'
============================================================
CORRELAÇÃO DE CVEs — DAWN (192.168.56.104)
Baseado nas versões detectadas. Validar com 01_nmap_vuln.txt.
============================================================

--- Apache httpd 2.4.38 (Debian) ---
CVE-2019-0211  | CVSS 7.8  | LOCAL priv esc via mod_prefork (Apache < 2.4.39)
CVE-2019-0220  | CVSS 5.3  | URL normalização / path traversal
CVE-2019-0196  | CVSS 5.3  | Use-after-free em mod_http2
CVE-2017-9798  | CVSS 7.5  | Optionsbleed — vazamento de memória via OPTIONS
Ref: https://httpd.apache.org/security/vulnerabilities_24.html

--- Samba 3.x – 4.x ---
CVE-2017-7494  | CVSS 9.8  | SambaCry — RCE via pipe IPC$ (Samba 3.5.0–4.6.3, share gravável)
CVE-2010-0926  | CVSS 5.8  | Directory traversal (wide links) em Samba 3.x
Ref: https://www.samba.org/samba/security/

--- MariaDB 10.3.15 ---
CVE-2021-27928 | CVSS 7.2  | RCE via wsrep_provider (autenticado) → < 10.4.19
CVE-2016-6662  | CVSS 9.8  | RCE via my.cnf injection (classe MySQL/MariaDB)
Nota: acesso root sem senha / SELECT INTO OUTFILE são vetores de config, não CVE.
Ref: https://mariadb.com/kb/en/security/

--- SMB geral ---
MS17-010 (EternalBlue): confirmar via smb-vuln-ms17-010 em 01_nmap_vuln.txt
(em Samba/Linux normalmente NÃO se aplica — é vetor Windows)
============================================================
CVES
ok "OK: 05_cve_correlacao.txt"
fi

# ============================================================
# RESUMO
# ============================================================
sep "RESUMO — COLETA CONCLUÍDA"
echo "ALVO: $TARGET ($HOSTNAME_T) | FIM: $(date '+%Y-%m-%d %H:%M:%S')" | tee -a "$LOG"
echo "SAÍDA: $OUT/" | tee -a "$LOG"
echo "" | tee -a "$LOG"
echo "ARQUIVOS GERADOS:" | tee -a "$LOG"
ls -lhS "$OUT/" | tee -a "$LOG"
echo "" | tee -a "$LOG"
echo "Arquivos vazios (etapa falhou/sem resultado):" | tee -a "$LOG"
find "$OUT" -maxdepth 1 -type f -empty -printf "  %f\n" | tee -a "$LOG"
echo "" | tee -a "$LOG"
echo "Para reexecutar SÓ o que faltou:  OUT=$OUT sudo bash $0" | tee -a "$LOG"
echo "Para compactar:  tar czf dawn_recon.tar.gz $OUT/" | tee -a "$LOG"
