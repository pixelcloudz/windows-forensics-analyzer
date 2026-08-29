#!/bin/bash
###############################################################################
#
#   STUDENT NAME : Astra Lynn
#   STUDENT CODE : s13
#   CLASS CODE   : 773642
#   LECTURER     : Natali Erez
#
###############################################################################

# ----------------------------------------------------------------------------
# Safety / shell options
#   -u : error on unset variables
#   -o pipefail : a pipeline fails if any command in it fails
# NOTE: we deliberately do NOT use `set -e` because forensic tools are
# expected to fail/return non-zero on carved data that doesn't match a
# signature - we want to keep going and just log the outcome of each step.
# ----------------------------------------------------------------------------
set -u -o pipefail

###############################################################################
# 0. GLOBAL CONFIGURATION / COLORS / BANNER
###############################################################################

readonly SCRIPT_VERSION="1.0"
readonly START_EPOCH=$(date +%s)
readonly START_TIME_HUMAN=$(date '+%Y-%m-%d %H:%M:%S')
# Detect the home directory of the user who launched sudo.
if [[ -n "${SUDO_USER:-}" ]]; then
    ORIGINAL_HOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
else
    ORIGINAL_HOME="$HOME"
fi
readonly ORIGINAL_HOME
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"


# Colors for readable CLI output (Creativity - task 4)
readonly C_RED='\033[0;31m'
readonly C_GREEN='\033[0;32m'
readonly C_YELLOW='\033[1;33m'
readonly C_BLUE='\033[0;34m'
readonly C_CYAN='\033[0;36m'
readonly C_BOLD='\033[1m'
readonly C_RESET='\033[0m'

log_info()    { echo -e "${C_CYAN}[*]${C_RESET} $*"; }
log_ok()      { echo -e "${C_GREEN}[+]${C_RESET} $*"; }
log_warn()    { echo -e "${C_YELLOW}[!]${C_RESET} $*"; }
log_err()     { echo -e "${C_RED}[-]${C_RESET} $*"; }
log_section() { echo -e "\n${C_BOLD}${C_BLUE}==== $* ====${C_RESET}"; }

banner() {
    echo -e "${C_BOLD}${C_CYAN}"
    cat << "EOF"
===============================================================
   A N A L Y Z E R
   Windows Forensics Automation Tool  |  Program Code: NX212
===============================================================
EOF
    echo -e "${C_RESET}"
}

###############################################################################
# 1.1  ROOT CHECK
###############################################################################
check_root() {
    log_section "Step 1.1 - Root Privilege Check"
    if [[ "$(id -u)" -ne 0 ]]; then
        log_err "This script must be run as root (current user: $(whoami))."
        log_err "Re-run with: sudo ./Analyzer.sh"
        exit 1
    fi
    log_ok "Running as root. Continuing."
}

###############################################################################
# 1.2  USER INPUT - TARGET FILE
###############################################################################
get_target_file() {
    log_section "Step 1.2 - Target File Selection"

    # Allow the file to be passed as $1 so the tool can also be scripted;
    # otherwise fall back to an interactive prompt. This is the ONLY
    # required user input in the whole run.
    if [[ $# -ge 1 && -n "${1:-}" ]]; then
        TARGET_FILE="$1"
    else
        read -rp "$(echo -e "${C_YELLOW}Enter the full path of the image/file to analyze: ${C_RESET}")" TARGET_FILE
    fi

    if [[ -z "$TARGET_FILE" ]]; then
        log_err "No file path provided. Exiting."
        exit 1
    fi

    if [[ ! -e "$TARGET_FILE" ]]; then
        log_err "File not found: $TARGET_FILE"
        exit 1
    fi

    if [[ ! -r "$TARGET_FILE" ]]; then
        log_err "File is not readable: $TARGET_FILE"
        exit 1
    fi

    TARGET_FILE="$(readlink -f "$TARGET_FILE")"
    TARGET_BASENAME="$(basename "$TARGET_FILE")"
    TARGET_SIZE_BYTES=$(stat -c%s "$TARGET_FILE")
    TARGET_SIZE_HUMAN=$(du -h "$TARGET_FILE" | cut -f1)

    log_ok "Target file : $TARGET_FILE"
    log_ok "Size        : $TARGET_SIZE_HUMAN ($TARGET_SIZE_BYTES bytes)"

    # Chain-of-custody style hashing so the investigator can prove the
    # evidence file was not modified during analysis (Creativity - task 4).
    log_info "Computing hashes for chain-of-custody..."
    TARGET_MD5=$(md5sum "$TARGET_FILE" | awk '{print $1}')
    TARGET_SHA256=$(sha256sum "$TARGET_FILE" | awk '{print $1}')
    log_ok "MD5    : $TARGET_MD5"
    log_ok "SHA256 : $TARGET_SHA256"
}

###############################################################################
# 1.3  TOOL INSTALLATION
###############################################################################

# List of apt package names required for the toolkit.
REQUIRED_APT_PACKAGES=(foremost binwalk bulk-extractor binutils file unzip zip python3 python3-pip)

# Binaries we check for on PATH (some map 1:1 to packages, some don't).
REQUIRED_BINARIES=(foremost binwalk bulk_extractor strings file zip unzip)

install_missing_tools() {
    log_section "Step 1.3 - Forensic Toolkit Verification / Installation"

    local missing_bins=()
    for bin in "${REQUIRED_BINARIES[@]}"; do
        if ! command -v "$bin" &>/dev/null; then
            missing_bins+=("$bin")
        fi
    done

    if [[ ${#missing_bins[@]} -eq 0 ]]; then
        log_ok "All required carving tools are already installed."
    else
        log_warn "Missing tools detected: ${missing_bins[*]}"
        log_info "Attempting automatic installation via apt-get..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq >/dev/null 2>&1
        apt-get install -y "${REQUIRED_APT_PACKAGES[@]}" >/dev/null 2>&1

        # Re-check after install attempt
        local still_missing=()
        for bin in "${missing_bins[@]}"; do
            if ! command -v "$bin" &>/dev/null; then
                still_missing+=("$bin")
            fi
        done

        if [[ ${#still_missing[@]} -eq 0 ]]; then
            log_ok "All missing tools installed successfully."
        else
            log_warn "Could not auto-install: ${still_missing[*]}"
            log_warn "The corresponding analysis steps will be skipped gracefully."
        fi
    fi

    # Volatility is handled separately since it may be Volatility 2 (vol.py,
    # python2-based) or Volatility 3 (vol3 / a git checkout run with
    # 'python3 vol.py'). We only detect it here; installation attempt is
    # best-effort and non-fatal since many labs pre-install it in a venv.
    detect_volatility
}

# Detect whichever Volatility is available and normalize a single
# callable command into $VOL_CMD / $VOL_VERSION for later use.
detect_volatility() {
    VOL_CMD=""
    VOL_VERSION=""
    VOL3_CMD=""
    VOL2_CMD=""

    # Detect Volatility 3 without hiding a possible Volatility 2 fallback.
    if command -v vol &>/dev/null; then
        VOL3_CMD="vol"
    elif [[ -x "$ORIGINAL_HOME/volatility3-venv/bin/vol" ]]; then
        VOL3_CMD="$ORIGINAL_HOME/volatility3-venv/bin/vol"
    fi

    # Detect Volatility 2 independently. This lets us fall back for older
    # images (for example Windows XP) that Volatility 3 may not identify.
    if command -v vol.py &>/dev/null; then
        VOL2_CMD="vol.py"
    elif [[ -f "$SCRIPT_DIR/volatility/vol.py" ]] && command -v python2 &>/dev/null; then
        VOL2_CMD="python2 $SCRIPT_DIR/volatility/vol.py"
    elif [[ -f "$ORIGINAL_HOME/Projects/WFP/volatility/vol.py" ]] && command -v python2 &>/dev/null; then
        VOL2_CMD="python2 $ORIGINAL_HOME/Projects/WFP/volatility/vol.py"
    fi

    if [[ -n "$VOL3_CMD" ]]; then
        VOL_CMD="$VOL3_CMD"
        VOL_VERSION="3"
        log_ok "Volatility 3 detected -> using: $VOL3_CMD"
        if [[ -n "$VOL2_CMD" ]]; then
            log_ok "Volatility 2 fallback detected -> using: $VOL2_CMD"
        fi
    elif [[ -n "$VOL2_CMD" ]]; then
        VOL_CMD="$VOL2_CMD"
        VOL_VERSION="2"
        log_ok "Volatility 2 detected -> using: $VOL2_CMD"
    else
        log_warn "No working Volatility installation found."
        log_warn "Memory analysis will be skipped."
    fi
}

###############################################################################
# WORKSPACE SETUP  (1.5 - data saved into a directory)
###############################################################################
setup_workspace() {
    log_section "Step 1.5 - Output Workspace Creation"

    local ts
    ts=$(date '+%Y%m%d_%H%M%S')
    CASE_DIR="./Analyzer_Case_${TARGET_BASENAME}_${ts}"
    CARVE_DIR="$CASE_DIR/carved_data"
    NET_DIR="$CASE_DIR/network_traffic"
    STRINGS_DIR="$CASE_DIR/human_readable"
    VOL_DIR="$CASE_DIR/memory_analysis"
    REPORT_FILE="$CASE_DIR/report.txt"
    LOG_FILE="$CASE_DIR/analyzer.log"

    mkdir -p "$CARVE_DIR"/{foremost,binwalk,bulk_extractor} "$NET_DIR" "$STRINGS_DIR" "$VOL_DIR"

    # From here on, mirror everything to the log file as well as the screen.
    exec > >(tee -a "$LOG_FILE") 2>&1

    log_ok "Case directory created: $CASE_DIR"
}

###############################################################################
# 1.4 / 1.6 / 1.7  CARVING, NETWORK TRAFFIC, HUMAN-READABLE DATA
###############################################################################

run_foremost() {
    log_info "Running Foremost..."
    if command -v foremost &>/dev/null; then
        foremost -i "$TARGET_FILE" -o "$CARVE_DIR/foremost" -q &>/dev/null
        local count
        count=$(find "$CARVE_DIR/foremost" -type f ! -name "audit.txt" 2>/dev/null | wc -l)
        FOREMOST_COUNT=$count
        log_ok "Foremost finished - $count file(s) carved."
    else
        log_warn "foremost not installed - skipping."
        FOREMOST_COUNT=0
    fi
}

run_binwalk() {
    log_info "Running Binwalk..."
    if command -v binwalk &>/dev/null; then
        # -e : extract, -M : recursive matryoshka extraction, --dd : dump all
        # signatures it finds into the destination directory.
        (cd "$CARVE_DIR/binwalk" && binwalk -e -M --dd='.*' "$TARGET_FILE" &>/dev/null)
        local count
        count=$(find "$CARVE_DIR/binwalk" -type f 2>/dev/null | wc -l)
        BINWALK_COUNT=$count
        log_ok "Binwalk finished - $count file(s)/artifact(s) extracted."
    else
        log_warn "binwalk not installed - skipping."
        BINWALK_COUNT=0
    fi
}

run_bulk_extractor() {
    log_info "Running Bulk Extractor..."
    if command -v bulk_extractor &>/dev/null; then
        # -o requires a NON-existing directory, so use a fresh subfolder.
        local be_out="$CARVE_DIR/bulk_extractor/run"
        rm -rf "$be_out"
        bulk_extractor -o "$be_out" "$TARGET_FILE" &>/dev/null
        local count
        count=$(find "$be_out" -type f 2>/dev/null | wc -l)
        BULK_EXTRACTOR_COUNT=$count
        BULK_EXTRACTOR_OUT="$be_out"
        log_ok "Bulk Extractor finished - $count report/feature file(s) generated."
    else
        log_warn "bulk_extractor not installed - skipping."
        BULK_EXTRACTOR_COUNT=0
        BULK_EXTRACTOR_OUT=""
    fi
}

# 1.6 - Network traffic extraction & reporting.
extract_network_traffic() {
    log_section "Step 1.6 - Network Traffic Extraction"

    NETWORK_FOUND="no"

    # (a) bulk_extractor natively produces packet-related feature files
    #     (packets.pcap, ip.txt, tcp.txt, dns.txt, url.txt, etc.) when it
    #     detects network artifacts in the image/memory.
    if [[ -n "${BULK_EXTRACTOR_OUT:-}" && -d "$BULK_EXTRACTOR_OUT" ]]; then
        if [[ -f "$BULK_EXTRACTOR_OUT/packets.pcap" ]]; then
            cp "$BULK_EXTRACTOR_OUT/packets.pcap" "$NET_DIR/"
            NETWORK_FOUND="yes"
        fi
        for feat in ip.txt tcp.txt dns.txt url.txt url_facebook-address.txt; do
            if [[ -s "$BULK_EXTRACTOR_OUT/$feat" ]]; then
                cp "$BULK_EXTRACTOR_OUT/$feat" "$NET_DIR/" 2>/dev/null
                NETWORK_FOUND="yes"
            fi
        done
    fi

    # (b) Binwalk / Foremost can also carve raw .pcap files if a capture was
    #     embedded in the image.
    while IFS= read -r -d '' pcap; do
        cp "$pcap" "$NET_DIR/" 2>/dev/null
        NETWORK_FOUND="yes"
    done < <(find "$CARVE_DIR" -type f \( -iname "*.pcap" -o -iname "*.pcapng" \) -print0 2>/dev/null)

    if [[ "$NETWORK_FOUND" == "yes" ]]; then
        local total_size
        total_size=$(du -sh "$NET_DIR" 2>/dev/null | cut -f1)
        log_ok "Network traffic artifacts found!"
        log_ok "Location : $NET_DIR"
        log_ok "Total size: $total_size"
        log_info "Files:"
        find "$NET_DIR" -type f -printf "    - %f (%s bytes)\n" 2>/dev/null
    else
        log_warn "No network traffic artifacts detected in this image."
    fi
}

# 1.7 - Human readable / sensitive-data scan.
extract_human_readable() {
    log_section "Step 1.7 - Human-Readable & Sensitive Data Extraction"

    if ! command -v strings &>/dev/null; then
        log_warn "strings not installed - skipping this step."
        return
    fi

    log_info "Extracting printable strings from the raw image (this can take a while)..."
    strings -a -n 6 "$TARGET_FILE" > "$STRINGS_DIR/all_strings.txt" 2>/dev/null
    local total_lines
    total_lines=$(wc -l < "$STRINGS_DIR/all_strings.txt" 2>/dev/null || echo 0)
    log_ok "Extracted $total_lines printable string(s)."

    # Targeted greps for common sensitive/human-readable indicators.
    log_info "Scanning for executables, credentials, and user identifiers..."

    grep -Eio '[a-zA-Z0-9_\-\.]+\.exe' "$STRINGS_DIR/all_strings.txt" \
        | sort -u > "$STRINGS_DIR/executables_found.txt" 2>/dev/null

    grep -Eio '(user(name)?|login|uid)[=: ]{1,3}[a-zA-Z0-9_\-\.@]+' "$STRINGS_DIR/all_strings.txt" \
        | sort -u > "$STRINGS_DIR/usernames_found.txt" 2>/dev/null

    grep -Eio '(pass(word)?|pwd|pw)[=: ]{1,3}[^ ]+' "$STRINGS_DIR/all_strings.txt" \
        | sort -u > "$STRINGS_DIR/passwords_found.txt" 2>/dev/null

    grep -Eio '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b' "$STRINGS_DIR/all_strings.txt" \
        | sort -u > "$STRINGS_DIR/emails_found.txt" 2>/dev/null

    grep -Eo 'https?://[^ "'"'"'<>]+' "$STRINGS_DIR/all_strings.txt" \
        | sort -u > "$STRINGS_DIR/urls_found.txt" 2>/dev/null

    # Also look at what the carvers physically extracted to disk for real
    # executable files (as opposed to just the string "xyz.exe").
    find "$CARVE_DIR" -type f -iname "*.exe" > "$STRINGS_DIR/carved_executables.txt" 2>/dev/null

    EXE_COUNT=$(wc -l < "$STRINGS_DIR/executables_found.txt" 2>/dev/null || echo 0)
    USER_COUNT=$(wc -l < "$STRINGS_DIR/usernames_found.txt" 2>/dev/null || echo 0)
    PASS_COUNT=$(wc -l < "$STRINGS_DIR/passwords_found.txt" 2>/dev/null || echo 0)
    EMAIL_COUNT=$(wc -l < "$STRINGS_DIR/emails_found.txt" 2>/dev/null || echo 0)
    URL_COUNT=$(wc -l < "$STRINGS_DIR/urls_found.txt" 2>/dev/null || echo 0)
    CARVED_EXE_COUNT=$(wc -l < "$STRINGS_DIR/carved_executables.txt" 2>/dev/null || echo 0)

    log_ok ".exe references found      : $EXE_COUNT"
    log_ok "Username-like strings found: $USER_COUNT"
    log_ok "Password-like strings found: $PASS_COUNT"
    log_ok "Email addresses found      : $EMAIL_COUNT"
    log_ok "URLs found                 : $URL_COUNT"
    log_ok "Physical .exe files carved : $CARVED_EXE_COUNT"

    if [[ "$PASS_COUNT" -gt 0 ]]; then
        log_warn "Potential credential material detected - handle report as SENSITIVE."
    fi
}

run_all_carvers() {
    log_section "Step 1.4 - Automated Carving"
    run_foremost
    run_binwalk
    run_bulk_extractor
}

###############################################################################
# SECTION 2 - MEMORY ANALYSIS WITH VOLATILITY
###############################################################################

# 2.1 - Decide whether the target looks like a memory image at all before
# we waste time invoking Volatility on, say, an NTFS disk image.
is_memory_candidate() {
    local filetype
    filetype=$(file -b "$TARGET_FILE" 2>/dev/null)
    log_info "File magic identified as: $filetype"

    # Typical signs of RAM dumps: raw data w/ no filesystem, LiME headers,
    # crash-dump / hibernation headers, or the .raw/.mem/.vmem/.dmp
    # extensions themselves.
    shopt -s nocasematch
    if [[ "$TARGET_BASENAME" =~ \.(mem|raw|vmem|dmp|lime|img)$ ]] || \
       [[ "$filetype" =~ (data|LiME|crash|Hibernation|core file) ]]; then
        shopt -u nocasematch
        return 0
    fi
    shopt -u nocasematch
    return 1
}

memory_analysis() {
    log_section "Step 2.1 - Volatility Compatibility Check"

    if [[ -z "${VOL_CMD:-}" ]]; then
        log_warn "No working Volatility installation - skipping section 2 entirely."
        return
    fi

    if ! is_memory_candidate; then
        log_warn "Target does not appear to be a memory image - skipping Volatility analysis."
        return
    fi

    # Prefer Volatility 3, but fall back to Volatility 2 if windows.info
    # cannot identify an older Windows image.
    if [[ -n "${VOL3_CMD:-}" ]]; then
        VOL_CMD="$VOL3_CMD"
        VOL_VERSION="3"
        log_ok "Target looks like a memory image. Trying Volatility 3 first."

        if run_volatility3; then
            return
        fi

        if [[ -n "${VOL2_CMD:-}" ]]; then
            log_warn "Volatility 3 could not identify the image. Falling back to Volatility 2."
            VOL_CMD="$VOL2_CMD"
            VOL_VERSION="2"
            run_volatility2
            return
        fi

        log_warn "Volatility 3 could not identify the image and no Volatility 2 fallback was found."
        return
    fi

    if [[ -n "${VOL2_CMD:-}" ]]; then
        VOL_CMD="$VOL2_CMD"
        VOL_VERSION="2"
        log_ok "Target looks like a memory image. Proceeding with Volatility 2."
        run_volatility2
    fi
}

# 2.2 - Profile detection + 2.3/2.4/2.5 analysis, Volatility 3 flavor
# (Volatility 3 auto-detects the profile/symbol table internally, so
# "finding the profile" = running windows.info and caching the OS banner).
run_volatility3() {
    log_info "Identifying OS profile with 'windows.info'..."

    # Keep stderr for troubleshooting instead of throwing it away.
    if ! $VOL_CMD -f "$TARGET_FILE" windows.info \
        > "$VOL_DIR/profile_info.txt" \
        2> "$VOL_DIR/volatility3_error.txt"; then
        MEM_PROFILE=""
        log_warn "Volatility 3 windows.info failed for this image."
        return 1
    fi

    MEM_PROFILE=$(grep -i "Kernel Base\|NT Build\|Is64Bit" "$VOL_DIR/profile_info.txt" 2>/dev/null | tr '\n' ' ')
    if [[ -z "$MEM_PROFILE" ]]; then
        log_warn "Volatility 3 could not positively identify a Windows profile."
        return 1
    fi

    log_ok "Profile info: $MEM_PROFILE"

    log_section "Step 2.3 - Running Processes"
    $VOL_CMD -f "$TARGET_FILE" windows.pslist > "$VOL_DIR/pslist.txt" 2> "$VOL_DIR/pslist_error.txt" || true
    PROC_COUNT=$(($(wc -l < "$VOL_DIR/pslist.txt" 2>/dev/null || echo 1) - 1))
    (( PROC_COUNT < 0 )) && PROC_COUNT=0
    log_ok "Process list saved -> $VOL_DIR/pslist.txt ($PROC_COUNT processes)"

    log_section "Step 2.4 - Network Connections"
    $VOL_CMD -f "$TARGET_FILE" windows.netscan > "$VOL_DIR/netscan.txt" 2> "$VOL_DIR/netscan_error.txt" || true
    CONN_COUNT=$(($(wc -l < "$VOL_DIR/netscan.txt" 2>/dev/null || echo 1) - 1))
    (( CONN_COUNT < 0 )) && CONN_COUNT=0
    log_ok "Network connections saved -> $VOL_DIR/netscan.txt ($CONN_COUNT entries)"

    log_section "Step 2.5 - Registry Extraction"
    $VOL_CMD -f "$TARGET_FILE" windows.registry.hivelist > "$VOL_DIR/hivelist.txt" 2> "$VOL_DIR/hivelist_error.txt" || true
    $VOL_CMD -f "$TARGET_FILE" windows.registry.printkey \
        --key "Microsoft\\Windows NT\\CurrentVersion" > "$VOL_DIR/registry_currentversion.txt" \
        2> "$VOL_DIR/registry_error.txt" || true
    log_ok "Registry hive list + sample key dump saved to $VOL_DIR/"
    return 0
}

# Fallback for classic Volatility 2 (vol.py).
run_volatility2() {
    log_info "Identifying OS profile with 'imageinfo' (this can take a few minutes)..."
    $VOL_CMD -f "$TARGET_FILE" imageinfo > "$VOL_DIR/imageinfo.txt" 2> "$VOL_DIR/volatility2_error.txt"
    MEM_PROFILE=$(grep -m1 "Suggested Profile" "$VOL_DIR/imageinfo.txt" 2>/dev/null \
        | sed -E 's/.*: ([A-Za-z0-9_]+),.*/\1/')

    if [[ -z "$MEM_PROFILE" ]]; then
        log_warn "Could not determine a Volatility 2 profile - aborting memory analysis."
        return 1
    fi
    log_ok "Detected profile: $MEM_PROFILE"

    log_section "Step 2.3 - Running Processes"
    $VOL_CMD -f "$TARGET_FILE" --profile="$MEM_PROFILE" pslist > "$VOL_DIR/pslist.txt" 2> "$VOL_DIR/pslist_error.txt" || true
    PROC_COUNT=$(($(wc -l < "$VOL_DIR/pslist.txt" 2>/dev/null || echo 1) - 2))
    (( PROC_COUNT < 0 )) && PROC_COUNT=0
    log_ok "Process list saved -> $VOL_DIR/pslist.txt ($PROC_COUNT processes)"

    log_section "Step 2.4 - Network Connections"
    local network_plugin="netscan"
    if [[ "$MEM_PROFILE" == WinXP* || "$MEM_PROFILE" == Win2003* ]]; then
        network_plugin="connections"
    fi
    $VOL_CMD -f "$TARGET_FILE" --profile="$MEM_PROFILE" "$network_plugin" > "$VOL_DIR/network_connections.txt" \
        2> "$VOL_DIR/network_error.txt" || true
    CONN_COUNT=$(($(wc -l < "$VOL_DIR/network_connections.txt" 2>/dev/null || echo 1) - 2))
    (( CONN_COUNT < 0 )) && CONN_COUNT=0
    log_ok "Network connections saved -> $VOL_DIR/network_connections.txt ($CONN_COUNT entries; plugin: $network_plugin)"

    log_section "Step 2.5 - Registry Extraction"
    $VOL_CMD -f "$TARGET_FILE" --profile="$MEM_PROFILE" hivelist > "$VOL_DIR/hivelist.txt" \
        2> "$VOL_DIR/hivelist_error.txt" || true
    $VOL_CMD -f "$TARGET_FILE" --profile="$MEM_PROFILE" printkey \
        -K "Microsoft\\Windows NT\\CurrentVersion" > "$VOL_DIR/registry_currentversion.txt" \
        2> "$VOL_DIR/registry_error.txt" || true
    log_ok "Registry hive list + sample key dump saved to $VOL_DIR/"
    return 0
}

###############################################################################
# SECTION 3 - RESULTS
###############################################################################

# 3.1 / 3.2 - Build the human-readable report file.
generate_report() {
    log_section "Step 3.1 / 3.2 - Building Final Report"

    local end_epoch elapsed
    end_epoch=$(date +%s)
    elapsed=$((end_epoch - START_EPOCH))

    local total_extracted
    total_extracted=$(( ${FOREMOST_COUNT:-0} + ${BINWALK_COUNT:-0} + ${BULK_EXTRACTOR_COUNT:-0} ))

    {
        echo "==============================================================="
        echo " ANALYZER - AUTOMATED REPORT"
        echo "==============================================================="
        echo "Generated               : $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Analysis started        : $START_TIME_HUMAN"
        echo "Elapsed time            : ${elapsed}s"
        echo "Analyzed by (user)      : $(logname 2>/dev/null || echo root)"
        echo
        echo "--- EVIDENCE FILE -------------------------------------------"
        echo "File path               : $TARGET_FILE"
        echo "File size               : $TARGET_SIZE_HUMAN ($TARGET_SIZE_BYTES bytes)"
        echo "MD5                     : $TARGET_MD5"
        echo "SHA256                  : $TARGET_SHA256"
        echo
        echo "--- CARVING SUMMARY (Section 1) ------------------------------"
        echo "Foremost carved files   : ${FOREMOST_COUNT:-0}"
        echo "Binwalk extracted items : ${BINWALK_COUNT:-0}"
        echo "Bulk Extractor artifacts: ${BULK_EXTRACTOR_COUNT:-0}"
        echo "TOTAL files extracted   : $total_extracted"
        echo
        echo "Network traffic found   : $NETWORK_FOUND"
        echo
        echo ".exe string references  : ${EXE_COUNT:-0}"
        echo "Physical .exe files     : ${CARVED_EXE_COUNT:-0}"
        echo "Username-like strings   : ${USER_COUNT:-0}"
        echo "Password-like strings   : ${PASS_COUNT:-0}"
        echo "Email addresses         : ${EMAIL_COUNT:-0}"
        echo "URLs found              : ${URL_COUNT:-0}"
        echo
        echo "--- MEMORY ANALYSIS (Section 2) ------------------------------"
        if [[ -n "${MEM_PROFILE:-}" ]]; then
            echo "Volatility version used : ${VOL_VERSION:-N/A}"
            echo "Profile / OS info       : $MEM_PROFILE"
            echo "Processes found         : ${PROC_COUNT:-N/A}"
            echo "Network connections     : ${CONN_COUNT:-N/A}"
            echo "Registry hives dumped   : yes (see memory_analysis/hivelist.txt)"
        else
            echo "Memory analysis         : Skipped (not a memory image or Volatility unavailable)"
        fi
        echo
        echo "--- OUTPUT LOCATIONS ------------------------------------------"
        echo "Case directory          : $CASE_DIR"
        echo "Carved data             : $CARVE_DIR"
        echo "Network artifacts       : $NET_DIR"
        echo "Human-readable data     : $STRINGS_DIR"
        echo "Memory analysis         : $VOL_DIR"
        echo "Full run log            : $LOG_FILE"
        echo "==============================================================="
        echo " NOTE: Password/credential-like output should be treated as"
        echo " sensitive evidence and handled per your organization's"
        echo " chain-of-custody procedures."
        echo "==============================================================="
    } > "$REPORT_FILE"

    log_ok "Report written to: $REPORT_FILE"
}

# 3.3 - Zip everything for handoff.
package_results() {
    log_section "Step 3.3 - Packaging Results"

    if ! command -v zip &>/dev/null; then
        log_warn "zip not installed - leaving results as a plain directory: $CASE_DIR"
        return
    fi

    local zip_name="${CASE_DIR}.zip"
    ( cd "$(dirname "$CASE_DIR")" && zip -rq "$(basename "$zip_name")" "$(basename "$CASE_DIR")" )
    if [[ -f "$zip_name" ]]; then
        log_ok "All extracted files + report zipped -> $zip_name"
        log_ok "Zip size: $(du -h "$zip_name" | cut -f1)"
    else
        log_warn "Zip creation failed - raw case directory still available at: $CASE_DIR"
    fi
}

###############################################################################
# MAIN
###############################################################################
main() {
    banner
    check_root
    get_target_file "${1:-}"
    install_missing_tools
    setup_workspace

    run_all_carvers
    extract_network_traffic
    extract_human_readable

    memory_analysis

    generate_report
    package_results

    log_section "DONE"
    log_ok "Analysis complete in $(( $(date +%s) - START_EPOCH )) second(s)."
    log_ok "Investigator report: $REPORT_FILE"
}

main "$@"
