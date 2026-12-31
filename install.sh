#!/bin/bash
# Installs and updates this fork of 3x-ui (the 2.9 structure) from a release package.
# Nothing is ever fetched from upstream MHSanaei/3x-ui: its releases are 3.x.

repo="ali2000hos/3x-ui-classic"
# kept in a shell variable: no program this script starts inherits the token
gh_token="${GITHUB_TOKEN:-}"
unset GITHUB_TOKEN

red='\033[0;31m'
green='\033[0;32m'
blue='\033[0;34m'
yellow='\033[0;33m'
plain='\033[0m'

xui_folder="${XUI_MAIN_FOLDER:=/usr/local/x-ui}"
xui_service="${XUI_SERVICE:=/etc/systemd/system}"

fail() {
    echo -e "${red}$*${plain}" >&2
    exit 1
}

usage() {
    cat << USAGE
Usage: install.sh [--no-ssl] [--listen-all] [--sandbox] [--fail2ban] [PACKAGE.tar.gz | TAG]

  --no-ssl        get no certificate on a new install (behind a reverse proxy or an SSH tunnel)
  --listen-all    a new panel without a certificate still listens on every address;
                  without this it listens on 127.0.0.1
  --sandbox       run the panel service with systemd limits (kept by later updates)
  --fail2ban      install and maintain fail2ban (off by default)
  --no-fail2ban   skip setup for this run and preserve configured IP limits
  Configured IP limits are kept either way; without fail2ban they are only reported.

  PACKAGE.tar.gz  a release package on this machine; PACKAGE.tar.gz.sha256 must be beside it
  TAG             a release of github.com/${repo}
  (nothing)       its latest full release

Set GITHUB_TOKEN only if the repository is private to you.
An installed panel is updated in place; its login, port, path and certificate are kept.
USAGE
}

source_arg=""
update_only=""
no_ssl=""
listen_all=""
sandbox=""
fail2ban=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h | --help)
            usage
            exit 0
            ;;
        --update) update_only=1 ;;
        --no-ssl) no_ssl=1 ;;
        --listen-all) listen_all=1 ;;
        --sandbox) sandbox=1 ;;
        --fail2ban) fail2ban=1 ;;
        --no-fail2ban) fail2ban=off ;;
        -*) fail "Unknown option: $1" ;;
        *)
            [[ -z "${source_arg}" ]] || fail "Only one package or tag may be given."
            source_arg="$1"
            ;;
    esac
    shift
done

# check root
[[ $EUID -ne 0 ]] && fail "Fatal error: please run this script with root privilege"

# Check OS and set release variable
if [[ -f /etc/os-release ]]; then
    source /etc/os-release
    release=$ID
elif [[ -f /usr/lib/os-release ]]; then
    source /usr/lib/os-release
    release=$ID
else
    fail "Failed to check the system OS, please contact the author!"
fi
echo "The OS release is: $release"

arch() {
    case "$(uname -m)" in
        x86_64 | x64 | amd64) echo 'amd64' ;;
        i*86 | x86) echo '386' ;;
        armv8* | armv8 | arm64 | aarch64) echo 'arm64' ;;
        armv7* | armv7 | arm) echo 'armv7' ;;
        armv6* | armv6) echo 'armv6' ;;
        armv5* | armv5) echo 'armv5' ;;
        s390x) echo 's390x' ;;
        *) echo 'unsupported' ;;
    esac
}

[[ "$(arch)" != "unsupported" ]] || fail "Unsupported CPU architecture!"
echo "Arch: $(arch)"

# Simple helpers
is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && return 0 || return 1
}
is_ipv6() {
    [[ "$1" =~ : ]] && return 0 || return 1
}
is_ip() {
    is_ipv4 "$1" || is_ipv6 "$1"
}
is_domain() {
    [[ "$1" =~ ^([A-Za-z0-9](-*[A-Za-z0-9])*\.)+(xn--[a-z0-9]{2,}|[A-Za-z]{2,})$ ]] && return 0 || return 1
}

# Port helpers: /proc needs no tool that a slim system may lack
port_is_listening() {
    grep -qsE "^ *[0-9]+: [0-9A-F]+:$(printf '%04X' "$1") [0-9A-F]+:0000 0A " /proc/net/tcp /proc/net/tcp6
}

is_port_in_use() {
    port_is_listening "$1"
}

# 2096 is the subscription server's default port
is_usable_port() {
    [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535 && $1 != 2096)) && ! is_port_in_use "$1"
}

random_port() {
    local port
    while port=$(shuf -i 1024-62000 -n 1) && ! is_usable_port "${port}"; do :; done
    echo "${port}"
}

install_packages() {
    case "${release}" in
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol | centos)
            if command -v dnf > /dev/null 2>&1; then dnf install -y -q "$@"; else yum install -y "$@"; fi
            ;;
        arch | manjaro | parch) pacman -Sy --noconfirm --needed "$@" ;;
        opensuse-tumbleweed | opensuse-leap) zypper -q install -y "$@" ;;
        alpine) apk add -q "$@" ;;
        *) apt-get update -qq && apt-get install -y -q "$@" ;;
    esac
}

# Install what is missing, never upgrade the whole system. A server without a package mirror can
# still install a local package when the essentials are there.
install_base() {
    local cron=cron tz=tzdata
    case "${release}" in
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol | centos | arch | manjaro | parch) cron=cronie ;;
        opensuse-tumbleweed | opensuse-leap) tz=timezone ;;
        alpine) cron=dcron ;;
    esac
    install_packages "${cron}" curl tar "${tz}" socat ca-certificates openssl && return 0
    command -v curl > /dev/null && command -v tar > /dev/null && command -v openssl > /dev/null \
        || fail "Could not install curl, tar and openssl."
    echo -e "${yellow}Some packages could not be installed; SSL certificates may not work.${plain}"
}

gen_random_string() {
    local length="$1"
    openssl rand -base64 $((length * 2)) \
        | tr -dc 'a-zA-Z0-9' \
        | head -c "$length"
}

install_acme() {
    echo -e "${green}Installing acme.sh for SSL certificate management...${plain}"
    cd ~ || return 1
    curl -s https://get.acme.sh | sh > /dev/null 2>&1
    if [ $? -ne 0 ]; then
        echo -e "${red}Failed to install acme.sh${plain}"
        return 1
    else
        echo -e "${green}acme.sh installed successfully${plain}"
    fi
    return 0
}

setup_ssl_certificate() {
    local domain="$1"
    local server_ip="$2"
    local existing_port="$3"
    local existing_webBasePath="$4"

    echo -e "${green}Setting up SSL certificate...${plain}"

    # Check if acme.sh is installed
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        install_acme
        if [ $? -ne 0 ]; then
            echo -e "${yellow}Failed to install acme.sh, skipping SSL setup${plain}"
            return 1
        fi
    fi

    # Create certificate directory
    local certPath="/root/cert/${domain}"
    mkdir -p "$certPath"

    # Issue certificate
    echo -e "${green}Issuing SSL certificate for ${domain}...${plain}"
    echo -e "${yellow}Note: Port 80 must be open and accessible from the internet${plain}"

    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force > /dev/null 2>&1
    ~/.acme.sh/acme.sh --issue -d ${domain} --listen-v6 --standalone --httpport 80 --force

    if [ $? -ne 0 ]; then
        echo -e "${yellow}Failed to issue certificate for ${domain}${plain}"
        echo -e "${yellow}Please ensure port 80 is open and try again later with: x-ui${plain}"
        rm -rf ~/.acme.sh/${domain} 2> /dev/null
        rm -rf "$certPath" 2> /dev/null
        return 1
    fi

    # Install certificate
    ~/.acme.sh/acme.sh --installcert -d ${domain} \
        --key-file /root/cert/${domain}/privkey.pem \
        --fullchain-file /root/cert/${domain}/fullchain.pem \
        --reloadcmd "systemctl restart x-ui" > /dev/null 2>&1

    if [ $? -ne 0 ]; then
        echo -e "${yellow}Failed to install certificate${plain}"
        return 1
    fi

    # Enable auto-renew
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade > /dev/null 2>&1
    # Secure permissions: private key readable only by owner
    chmod 600 $certPath/privkey.pem 2> /dev/null
    chmod 644 $certPath/fullchain.pem 2> /dev/null

    # Set certificate for panel
    local webCertFile="/root/cert/${domain}/fullchain.pem"
    local webKeyFile="/root/cert/${domain}/privkey.pem"

    if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
        ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile" > /dev/null 2>&1
        echo -e "${green}SSL certificate installed and configured successfully!${plain}"
        return 0
    else
        echo -e "${yellow}Certificate files not found${plain}"
        return 1
    fi
}

# Prints the first stable global unicast IPv6 address of this server, if any.
detect_ipv6() {
    ip -6 addr show scope global 2> /dev/null \
        | awk '$1 == "inet6" && !/temporary|deprecated|tentative/ {sub(/\/.*/, "", $2); print $2}' \
        | grep -m1 '^[23]'
}

# Uses the caller's had_cert, ipv4, ipv6 and certDir.
cleanup_failed_ip_cert() {
    if [[ -n "${had_cert}" ]]; then
        echo -e "${yellow}The previous certificate in ${certDir} was kept.${plain}"
        return
    fi
    rm -rf ~/.acme.sh/${ipv4} 2> /dev/null
    [[ -n "$ipv6" ]] && rm -rf ~/.acme.sh/${ipv6} 2> /dev/null
    rm -rf ${certDir} 2> /dev/null
}

# Issue Let's Encrypt IP certificate with shortlived profile (~6 days validity)
# Requires acme.sh and port 80 open for HTTP-01 challenge
setup_ip_certificate() {
    local ipv4="$1"
    local ipv6="$2" # optional

    echo -e "${green}Setting up Let's Encrypt IP certificate (shortlived profile)...${plain}"
    echo -e "${yellow}Note: IP certificates are valid for ~6 days and will auto-renew.${plain}"
    echo -e "${yellow}Default listener is port 80. If you choose another port, ensure external port 80 forwards to it.${plain}"

    # Check for acme.sh
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        install_acme
        if [ $? -ne 0 ]; then
            echo -e "${red}Failed to install acme.sh${plain}"
            return 1
        fi
    fi

    # Validate IP address
    # the first address is the server's own: IPv6 on a server without IPv4
    if ! is_ip "$ipv4"; then
        echo -e "${red}Invalid IP address: $ipv4${plain}"
        return 1
    fi

    # Create certificate directory
    local certDir="/root/cert/ip"
    mkdir -p "$certDir"
    # a failed attempt must not delete a certificate that was working
    local had_cert=""
    [[ -s "${certDir}/fullchain.pem" && -s "${certDir}/privkey.pem" ]] && had_cert=1

    # Build domain arguments
    local domain_args="-d ${ipv4}"
    if [[ -n "$ipv6" ]] && is_ipv6 "$ipv6"; then
        domain_args="${domain_args} -d ${ipv6}"
        echo -e "${green}Including IPv6 address: ${ipv6}${plain}"
    fi

    # Set reload command for auto-renewal (add || true so it doesn't fail during first install)
    local reloadCmd="systemctl restart x-ui 2>/dev/null || rc-service x-ui restart 2>/dev/null || true"

    # Choose port for HTTP-01 listener (default 80, prompt override)
    local WebPort=""
    read -rp "Port to use for ACME HTTP-01 listener (default 80): " WebPort
    WebPort="${WebPort:-80}"
    if ! [[ "${WebPort}" =~ ^[0-9]+$ ]] || ((WebPort < 1 || WebPort > 65535)); then
        echo -e "${red}Invalid port provided. Falling back to 80.${plain}"
        WebPort=80
    fi
    echo -e "${green}Using port ${WebPort} for standalone validation.${plain}"
    if [[ "${WebPort}" -ne 80 ]]; then
        echo -e "${yellow}Reminder: Let's Encrypt still connects on port 80; forward external port 80 to ${WebPort}.${plain}"
    fi

    # Ensure chosen port is available
    while true; do
        if is_port_in_use "${WebPort}"; then
            echo -e "${yellow}Port ${WebPort} is in use.${plain}"

            local alt_port=""
            read -rp "Enter another port for acme.sh standalone listener (leave empty to abort): " alt_port
            alt_port="${alt_port// /}"
            if [[ -z "${alt_port}" ]]; then
                echo -e "${red}Port ${WebPort} is busy; cannot proceed.${plain}"
                return 1
            fi
            if ! [[ "${alt_port}" =~ ^[0-9]+$ ]] || ((alt_port < 1 || alt_port > 65535)); then
                echo -e "${red}Invalid port provided.${plain}"
                return 1
            fi
            WebPort="${alt_port}"
            continue
        else
            echo -e "${green}Port ${WebPort} is free and ready for standalone validation.${plain}"
            break
        fi
    done

    # Issue certificate with shortlived profile
    echo -e "${green}Issuing IP certificate for ${ipv4}...${plain}"
    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force > /dev/null 2>&1

    ~/.acme.sh/acme.sh --issue \
        ${domain_args} \
        --standalone \
        --server letsencrypt \
        --certificate-profile shortlived \
        --days 6 \
        --httpport ${WebPort} \
        --force

    if [ $? -ne 0 ]; then
        echo -e "${red}Failed to issue IP certificate${plain}"
        echo -e "${yellow}Please ensure port ${WebPort} is reachable (or forwarded from external port 80)${plain}"
        cleanup_failed_ip_cert
        return 1
    fi

    echo -e "${green}Certificate issued successfully, installing...${plain}"

    # Install certificate
    # Note: acme.sh may report "Reload error" and exit non-zero if reloadcmd fails,
    # but the cert files are still installed. We check for files instead of exit code.
    ~/.acme.sh/acme.sh --installcert -d ${ipv4} \
        --key-file "${certDir}/privkey.pem" \
        --fullchain-file "${certDir}/fullchain.pem" \
        --reloadcmd "${reloadCmd}" 2>&1 || true

    # Verify certificate files exist (don't rely on exit code - reloadcmd failure causes non-zero)
    if [[ ! -f "${certDir}/fullchain.pem" || ! -f "${certDir}/privkey.pem" ]]; then
        echo -e "${red}Certificate files not found after installation${plain}"
        cleanup_failed_ip_cert
        return 1
    fi

    echo -e "${green}Certificate files installed successfully${plain}"

    # Enable auto-upgrade for acme.sh (ensures cron job runs)
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade > /dev/null 2>&1

    # Secure permissions: private key readable only by owner
    chmod 600 ${certDir}/privkey.pem 2> /dev/null
    chmod 644 ${certDir}/fullchain.pem 2> /dev/null

    # Configure panel to use the certificate
    echo -e "${green}Setting certificate paths for the panel...${plain}"
    ${xui_folder}/x-ui cert -webCert "${certDir}/fullchain.pem" -webCertKey "${certDir}/privkey.pem"

    if [ $? -ne 0 ]; then
        echo -e "${yellow}Warning: Could not set certificate paths automatically${plain}"
        echo -e "${yellow}Certificate files are at:${plain}"
        echo -e "  Cert: ${certDir}/fullchain.pem"
        echo -e "  Key:  ${certDir}/privkey.pem"
    else
        echo -e "${green}Certificate paths configured successfully${plain}"
    fi

    echo -e "${green}IP certificate installed and configured successfully!${plain}"
    echo -e "${green}Certificate valid for ~6 days, auto-renews via acme.sh cron job.${plain}"
    echo -e "${yellow}acme.sh will automatically renew and reload x-ui before expiry.${plain}"
    return 0
}

# Comprehensive manual SSL certificate issuance via acme.sh
ssl_cert_issue() {
    local existing_webBasePath=$(${xui_folder}/x-ui setting -show true | grep 'webBasePath:' | awk -F': ' '{print $2}' | tr -d '[:space:]' | sed 's#^/##')
    local existing_port=$(${xui_folder}/x-ui setting -show true | grep 'port:' | awk -F': ' '{print $2}' | tr -d '[:space:]')

    # check for acme.sh first
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        echo "acme.sh could not be found. Installing now..."
        cd ~ || return 1
        curl -s https://get.acme.sh | sh
        if [ $? -ne 0 ]; then
            echo -e "${red}Failed to install acme.sh${plain}"
            return 1
        else
            echo -e "${green}acme.sh installed successfully${plain}"
        fi
    fi

    # get the domain here, and we need to verify it
    local domain=""
    while true; do
        read -rp "Please enter your domain name: " domain
        domain="${domain// /}" # Trim whitespace

        if [[ -z "$domain" ]]; then
            echo -e "${red}Domain name cannot be empty. Please try again.${plain}"
            continue
        fi

        if ! is_domain "$domain"; then
            echo -e "${red}Invalid domain format: ${domain}. Please enter a valid domain name.${plain}"
            continue
        fi

        break
    done
    echo -e "${green}Your domain is: ${domain}, checking it...${plain}"
    SSL_ISSUED_DOMAIN="${domain}"

    # detect existing certificate and reuse it if present
    local cert_exists=0
    if ~/.acme.sh/acme.sh --list 2> /dev/null | awk '{print $1}' | grep -Fxq "${domain}"; then
        cert_exists=1
        local certInfo=$(~/.acme.sh/acme.sh --list 2> /dev/null | grep -F "${domain}")
        echo -e "${yellow}Existing certificate found for ${domain}, will reuse it.${plain}"
        [[ -n "${certInfo}" ]] && echo "$certInfo"
    else
        echo -e "${green}Your domain is ready for issuing certificates now...${plain}"
    fi

    # create a directory for the certificate
    certPath="/root/cert/${domain}"
    mkdir -p "$certPath"

    # get the port number for the standalone server
    local WebPort=80
    read -rp "Please choose which port to use (default is 80): " WebPort
    if [[ ${WebPort} -gt 65535 || ${WebPort} -lt 1 ]]; then
        echo -e "${yellow}Your input ${WebPort} is invalid, will use default port 80.${plain}"
        WebPort=80
    fi
    echo -e "${green}Will use port: ${WebPort} to issue certificates. Please make sure this port is open.${plain}"

    # Stop panel temporarily
    echo -e "${yellow}Stopping panel temporarily...${plain}"
    systemctl stop x-ui 2> /dev/null || rc-service x-ui stop 2> /dev/null

    if [[ ${cert_exists} -eq 0 ]]; then
        # issue the certificate
        ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force
        ~/.acme.sh/acme.sh --issue -d ${domain} --listen-v6 --standalone --httpport ${WebPort} --force
        if [ $? -ne 0 ]; then
            echo -e "${red}Issuing certificate failed, please check logs.${plain}"
            rm -rf ~/.acme.sh/${domain}
            systemctl start x-ui 2> /dev/null || rc-service x-ui start 2> /dev/null
            return 1
        else
            echo -e "${green}Issuing certificate succeeded, installing certificates...${plain}"
        fi
    else
        echo -e "${green}Using existing certificate, installing certificates...${plain}"
    fi

    # Setup reload command
    reloadCmd="systemctl restart x-ui || rc-service x-ui restart"
    echo -e "${green}Default --reloadcmd for ACME is: ${yellow}systemctl restart x-ui || rc-service x-ui restart${plain}"
    echo -e "${green}This command will run on every certificate issue and renew.${plain}"
    read -rp "Would you like to modify --reloadcmd for ACME? (y/n): " setReloadcmd
    if [[ "$setReloadcmd" == "y" || "$setReloadcmd" == "Y" ]]; then
        echo -e "\n${green}\t1.${plain} Preset: systemctl reload nginx ; systemctl restart x-ui"
        echo -e "${green}\t2.${plain} Input your own command"
        echo -e "${green}\t0.${plain} Keep default reloadcmd"
        read -rp "Choose an option: " choice
        case "$choice" in
            1)
                echo -e "${green}Reloadcmd is: systemctl reload nginx ; systemctl restart x-ui${plain}"
                reloadCmd="systemctl reload nginx ; systemctl restart x-ui"
                ;;
            2)
                echo -e "${yellow}It's recommended to put x-ui restart at the end${plain}"
                read -rp "Please enter your custom reloadcmd: " reloadCmd
                echo -e "${green}Reloadcmd is: ${reloadCmd}${plain}"
                ;;
            *)
                echo -e "${green}Keeping default reloadcmd${plain}"
                ;;
        esac
    fi

    # install the certificate
    local installOutput=""
    installOutput=$(~/.acme.sh/acme.sh --installcert -d ${domain} \
        --key-file /root/cert/${domain}/privkey.pem \
        --fullchain-file /root/cert/${domain}/fullchain.pem --reloadcmd "${reloadCmd}" 2>&1)
    local installRc=$?
    echo "${installOutput}"

    local installWroteFiles=0
    if echo "${installOutput}" | grep -q "Installing key to:" && echo "${installOutput}" | grep -q "Installing full chain to:"; then
        installWroteFiles=1
    fi

    if [[ -f "/root/cert/${domain}/privkey.pem" && -f "/root/cert/${domain}/fullchain.pem" && (${installRc} -eq 0 || ${installWroteFiles} -eq 1) ]]; then
        echo -e "${green}Installing certificate succeeded, enabling auto renew...${plain}"
    else
        echo -e "${red}Installing certificate failed, exiting.${plain}"
        if [[ ${cert_exists} -eq 0 ]]; then
            rm -rf ~/.acme.sh/${domain}
        fi
        systemctl start x-ui 2> /dev/null || rc-service x-ui start 2> /dev/null
        return 1
    fi

    # enable auto-renew
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade
    if [ $? -ne 0 ]; then
        echo -e "${yellow}Auto renew setup had issues, certificate details:${plain}"
        ls -lah /root/cert/${domain}/
        # Secure permissions: private key readable only by owner
        chmod 600 $certPath/privkey.pem 2> /dev/null
        chmod 644 $certPath/fullchain.pem 2> /dev/null
    else
        echo -e "${green}Auto renew succeeded, certificate details:${plain}"
        ls -lah /root/cert/${domain}/
        # Secure permissions: private key readable only by owner
        chmod 600 $certPath/privkey.pem 2> /dev/null
        chmod 644 $certPath/fullchain.pem 2> /dev/null
    fi

    # start panel
    systemctl start x-ui 2> /dev/null || rc-service x-ui start 2> /dev/null

    # Prompt user to set panel paths after successful certificate installation
    read -rp "Would you like to set this certificate for the panel? (y/n): " setPanel
    if [[ "$setPanel" == "y" || "$setPanel" == "Y" ]]; then
        local webCertFile="/root/cert/${domain}/fullchain.pem"
        local webKeyFile="/root/cert/${domain}/privkey.pem"

        if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
            ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
            echo -e "${green}Certificate paths set for the panel${plain}"
            echo -e "${green}Certificate File: $webCertFile${plain}"
            echo -e "${green}Private Key File: $webKeyFile${plain}"
            echo ""
            echo -e "${green}Access URL: https://${domain}:${existing_port}/${existing_webBasePath}${plain}"
            echo -e "${yellow}Panel will restart to apply SSL certificate...${plain}"
            systemctl restart x-ui 2> /dev/null || rc-service x-ui restart 2> /dev/null
        else
            echo -e "${red}Error: Certificate or private key file not found for domain: $domain.${plain}"
        fi
    else
        echo -e "${yellow}Skipping panel path setting.${plain}"
    fi

    return 0
}

# Reusable interactive SSL setup (domain or IP)
# Sets global `SSL_HOST` to the chosen domain/IP for Access URL usage
prompt_and_setup_ssl() {
    local panel_port="$1"
    local web_base_path="$2" # expected without leading slash
    local server_ip="$3"

    local ssl_choice=""

    echo -e "${yellow}Choose SSL certificate setup method:${plain}"
    echo -e "${green}1.${plain} Let's Encrypt for Domain (90-day validity, auto-renews)"
    echo -e "${green}2.${plain} Let's Encrypt for IP Address (6-day validity, auto-renews)"
    echo -e "${green}3.${plain} Custom SSL Certificate (Path to existing files)"
    echo -e "${green}4.${plain} Skip SSL (behind a reverse proxy, or reached through an SSH tunnel)"
    echo -e "${blue}Note:${plain} Options 1 & 2 require port 80 open. Option 3 requires manual paths."
    read -rp "Choose an option (default 2 for IP): " ssl_choice
    ssl_choice="${ssl_choice// /}" # Trim whitespace

    # Default to 2 (IP cert) if input is empty or invalid
    if [[ "$ssl_choice" != "1" && "$ssl_choice" != "3" && "$ssl_choice" != "4" ]]; then
        ssl_choice="2"
    fi

    case "$ssl_choice" in
        1)
            # User chose Let's Encrypt domain option
            echo -e "${green}Using Let's Encrypt for domain certificate...${plain}"
            if ssl_cert_issue; then
                local cert_domain="${SSL_ISSUED_DOMAIN}"
                if [[ -z "${cert_domain}" ]]; then
                    cert_domain=$(~/.acme.sh/acme.sh --list 2> /dev/null | tail -1 | awk '{print $1}')
                fi

                if [[ -n "${cert_domain}" ]]; then
                    SSL_HOST="${cert_domain}"
                    echo -e "${green}✓ SSL certificate configured successfully with domain: ${cert_domain}${plain}"
                else
                    echo -e "${yellow}SSL setup may have completed, but domain extraction failed${plain}"
                    SSL_HOST="${server_ip}"
                fi
            else
                echo -e "${red}SSL certificate setup failed for domain mode.${plain}"
                SSL_HOST="${server_ip}"
            fi
            ;;
        2)
            # User chose Let's Encrypt IP certificate option
            echo -e "${green}Using Let's Encrypt for IP certificate (shortlived profile)...${plain}"

            # Ask for optional IPv6
            local ipv6_addr="" detected_ipv6 answer
            detected_ipv6=$(detect_ipv6)
            if [[ -n "${detected_ipv6}" && "${detected_ipv6}" != "${server_ip}" ]]; then
                read -rp "Detected IPv6 address ${detected_ipv6}. Include it in the certificate? [y/N]: " answer
                [[ "${answer}" != "y" && "${answer}" != "Y" ]] || ipv6_addr="${detected_ipv6}"
            fi
            if [[ -z "${ipv6_addr}" ]]; then
                read -rp "Another IPv6 address to include? (leave empty to skip): " ipv6_addr
                ipv6_addr="${ipv6_addr// /}" # Trim whitespace
            fi

            # Stop panel if running (port 80 needed)
            if [[ $release == "alpine" ]]; then
                rc-service x-ui stop > /dev/null 2>&1
            else
                systemctl stop x-ui > /dev/null 2>&1
            fi

            setup_ip_certificate "${server_ip}" "${ipv6_addr}"
            if [ $? -eq 0 ]; then
                SSL_HOST="${server_ip}"
                echo -e "${green}✓ Let's Encrypt IP certificate configured successfully${plain}"
            else
                echo -e "${red}✗ IP certificate setup failed. Please check port 80 is open.${plain}"
                SSL_HOST="${server_ip}"
            fi
            ;;
        3)
            # User chose Custom Paths (User Provided) option
            echo -e "${green}Using custom existing certificate...${plain}"
            local custom_cert=""
            local custom_key=""
            local custom_domain=""

            # 3.1 Request Domain to compose Panel URL later
            read -rp "Please enter domain name certificate issued for: " custom_domain
            custom_domain="${custom_domain// /}" # Remove spaces

            # 3.2 Loop for Certificate Path
            while true; do
                read -rp "Input certificate path (keywords: .crt / fullchain): " custom_cert
                # Strip quotes if present
                custom_cert=$(echo "$custom_cert" | tr -d '"' | tr -d "'")

                if [[ -f "$custom_cert" && -r "$custom_cert" && -s "$custom_cert" ]]; then
                    break
                elif [[ ! -f "$custom_cert" ]]; then
                    echo -e "${red}Error: File does not exist! Try again.${plain}"
                elif [[ ! -r "$custom_cert" ]]; then
                    echo -e "${red}Error: File exists but is not readable (check permissions)!${plain}"
                else
                    echo -e "${red}Error: File is empty!${plain}"
                fi
            done

            # 3.3 Loop for Private Key Path
            while true; do
                read -rp "Input private key path (keywords: .key / privatekey): " custom_key
                # Strip quotes if present
                custom_key=$(echo "$custom_key" | tr -d '"' | tr -d "'")

                if [[ -f "$custom_key" && -r "$custom_key" && -s "$custom_key" ]]; then
                    break
                elif [[ ! -f "$custom_key" ]]; then
                    echo -e "${red}Error: File does not exist! Try again.${plain}"
                elif [[ ! -r "$custom_key" ]]; then
                    echo -e "${red}Error: File exists but is not readable (check permissions)!${plain}"
                else
                    echo -e "${red}Error: File is empty!${plain}"
                fi
            done

            # 3.4 Apply Settings via x-ui binary
            ${xui_folder}/x-ui cert -webCert "$custom_cert" -webCertKey "$custom_key" > /dev/null 2>&1

            # Set SSL_HOST for composing Panel URL
            if [[ -n "$custom_domain" ]]; then
                SSL_HOST="$custom_domain"
            else
                SSL_HOST="${server_ip}"
            fi

            echo -e "${green}✓ Custom certificate paths applied.${plain}"
            echo -e "${yellow}Note: You are responsible for renewing these files externally.${plain}"

            systemctl restart x-ui > /dev/null 2>&1 || rc-service x-ui restart > /dev/null 2>&1
            ;;
        *)
            echo -e "${yellow}Skipping SSL setup.${plain}"
            SSL_HOST="${server_ip}"
            ;;
    esac
}

# systemd reads these from the unit's EnvironmentFile and the panel then adds what its own .env
# has and they lack; the database commands below must see the same
load_env_file() {
    local file line value name
    case "${release}" in
        ubuntu | debian | armbian) file=/etc/default/x-ui ;;
        arch | manjaro | parch | alpine) file=/etc/conf.d/x-ui ;;
        *) file=/etc/sysconfig/x-ui ;;
    esac
    for file in "${file}" "${xui_folder}/.env"; do
        [[ -r "${file}" ]] || continue
        while IFS= read -r line || [[ -n "${line}" ]]; do
            [[ "${line}" =~ ^[[:space:]]*(export[[:space:]]+)?(XUI_[A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
            name=${BASH_REMATCH[2]}
            value=${BASH_REMATCH[3]}
            value=${value#[\"\']}
            value=${value%[\"\']}
            [[ "${file}" == "${xui_folder}/.env" && -n "${!name+set}" ]] || export "${name}=${value}"
        done < "${file}"
    done
}

# The token goes to curl on standard input: not in the process list, not on disk.
gh_curl() {
    { [[ -z "${gh_token}" ]] || printf 'header = "Authorization: Bearer %s"\n' "${gh_token}"; } \
        | curl --proto '=https' -fsSL -K - "$@"
}

# download_release TAG DIR puts this fork's package and its checksum in DIR
download_release() {
    local tag="$1" dir="$2" api="https://api.github.com/repos/${repo}" release_json name asset_url
    command -v curl > /dev/null 2>&1 && command -v jq > /dev/null 2>&1 || install_packages curl jq ca-certificates
    command -v curl > /dev/null 2>&1 && command -v jq > /dev/null 2>&1 || fail "curl and jq are needed to download a release."
    [[ "${gh_token}" =~ ^[A-Za-z0-9_]*$ ]] || fail "GITHUB_TOKEN does not look like a GitHub token."

    if [[ -n "${tag}" ]]; then
        [[ "${tag}" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]] || fail "Not a release tag or a package file: ${tag}"
        release_json=$(gh_curl -H 'Accept: application/vnd.github+json' "${api}/releases/tags/${tag}")
    else
        release_json=$(gh_curl -H 'Accept: application/vnd.github+json' "${api}/releases/latest")
    fi || fail "Could not read the release from github.com/${repo}.
Check the tag and the network; a private repository needs GITHUB_TOKEN.
\"Latest\" does not include prereleases: name the tag to install one."

    echo -e "${green}Downloading release $(jq -r '.tag_name' <<< "${release_json}") of ${repo}...${plain}"
    name="x-ui-linux-$(arch).tar.gz"
    for name in "${name}" "${name}.sha256"; do
        # the API address of the asset: the browser address does not take a token
        asset_url=$(jq -r --arg name "${name}" '.assets[] | select(.name == $name) | .url' <<< "${release_json}")
        [[ "${asset_url}" == "${api}/releases/assets/"* ]] || fail "The release has no ${name}."
        gh_curl -H 'Accept: application/octet-stream' -o "${dir}/${name}" "${asset_url}" || fail "Downloading ${name} failed."
    done
}

# The .sha256 published beside a package must match it, or nothing is changed.
verify_checksum() {
    local expected actual
    [[ -r "$1.sha256" ]] || fail "$1.sha256 is missing: a package is installed only with its checksum beside it."
    expected=$(awk 'NR == 1 {print tolower($1)}' "$1.sha256")
    actual=$(sha256sum "$1" | awk '{print $1}')
    [[ "${expected}" =~ ^[0-9a-f]{64}$ && "${expected}" == "${actual}" ]] \
        || fail "Checksum mismatch: $1 is damaged or is not the published package."
    echo -e "${green}Checksum verified.${plain}"
}

# Unpack into the staging folder and make sure it is a panel this script may install.
stage_package() {
    local package="$1" staged="${work}/x-ui" version
    tar -xzf "${package}" -C "${work}" || fail "Could not unpack ${package}."
    [[ -f "${staged}/x-ui" && -f "${staged}/x-ui.sh" && -f "${staged}/bin/xray-linux-$(arch)" ]] \
        || fail "${package} is not an x-ui package for $(arch)."
    chown -R root:root "${staged}"
    chmod +x "${staged}/x-ui" "${staged}/x-ui.sh" "${staged}/bin/xray-linux-$(arch)"
    [[ -f "${staged}/install.sh" ]] && chmod +x "${staged}/install.sh" "${staged}/update.sh"
    version=$("${staged}/x-ui" -v) || fail "The panel in ${package} does not run on this machine."
    [[ "${version}" == 2.9.* ]] || fail "Refusing version ${version}: this script installs only the 2.9 line."
    new_version="${version}"
    case "$(arch)" in
        armv5 | armv6 | armv7) mv "${staged}/bin/xray-linux-$(arch)" "${staged}/bin/xray-linux-arm" ;;
    esac
}

# copy what the new package does not have, folder by folder (cp -n differs between systems)
keep_added_files() {
    local from="$1" to="$2" entry name
    for entry in "${from}"/* "${from}"/.[!.]*; do
        [[ -e "${entry}" || -L "${entry}" ]] || continue
        name=${entry##*/}
        if [[ ! -e "${to}/${name}" && ! -L "${to}/${name}" ]]; then
            cp -a "${entry}" "${to}/${name}" || return 1
        elif [[ -d "${entry}" && ! -L "${entry}" && -d "${to}/${name}" ]]; then
            keep_added_files "${entry}" "${to}/${name}" || return 1
        fi
    done
}

# replace a file by rename, so that a script that is running keeps its old content
put_file() {
    cp -f "$1" "$2.new" && chmod "$3" "$2.new" && mv -f "$2.new" "$2"
}

unit_path() {
    if [[ "${release}" == "alpine" ]]; then
        echo /etc/init.d/x-ui
    else
        echo "${xui_service}/x-ui.service"
    fi
}

install_service() {
    local file
    case "${release}" in
        alpine) file=x-ui.rc ;;
        ubuntu | debian | armbian) file=x-ui.service.debian ;;
        arch | manjaro | parch) file=x-ui.service.arch ;;
        *) file=x-ui.service.rhel ;;
    esac
    [[ -f "${xui_folder}/${file}" ]] || return 1
    # the Arch unit names the folder of a distribution package
    sed -e "s#/usr/lib/x-ui#/usr/local/x-ui#g" -e "s#/usr/local/x-ui#${xui_folder}#g" "${xui_folder}/${file}" > "${work}/unit" || return 1
    if [[ "${release}" == "alpine" ]]; then
        put_file "${work}/unit" "$(unit_path)" 755 && rc-update add x-ui > /dev/null 2>&1
    else
        put_file "${work}/unit" "$(unit_path)" 644 && systemctl daemon-reload && systemctl enable x-ui > /dev/null 2>&1
    fi
}

sandbox_path() {
    echo "${xui_service}/x-ui.service.d/10-xui-sandbox.conf"
}

# only on request; a sandbox that is already there is refreshed from the new package
install_sandbox() {
    [[ -n "${sandbox}" || -f "$(sandbox_path)" ]] || return 0
    if [[ "${release}" == "alpine" ]]; then
        echo -e "${yellow}--sandbox needs systemd; OpenRC has no equivalent.${plain}"
        return 0
    fi
    mkdir -p "$(dirname "$(sandbox_path)")" || return 1
    sed "s#/usr/local/x-ui#${xui_folder}#g" "${xui_folder}/x-ui.sandbox.conf" > "${work}/sandbox" || return 1
    put_file "${work}/sandbox" "$(sandbox_path)" 644 && systemctl daemon-reload
}

panel_service() {
    if [[ "${release}" == "alpine" ]]; then
        rc-service x-ui "$1"
    else
        systemctl "$1" x-ui
    fi
}

panel_port() {
    if [[ "${XUI_PORT}" =~ ^[0-9]+$ ]]; then
        echo "${XUI_PORT}"
    else
        "${xui_folder}/x-ui" setting -show true | awk -F': ' '/^port:/ {print $2}'
    fi
}

xui_pid() {
    local exe
    for exe in /proc/[0-9]*/exe; do
        if [[ "$(readlink "${exe}" 2> /dev/null)" == "${xui_folder}/x-ui" ]]; then
            basename "${exe%/exe}"
            return 0
        fi
    done
    return 1
}

# the core runs from the panel's bin folder
xray_pid() {
    local exe path bin
    bin=$(cd "${xui_folder}" 2> /dev/null && cd "${XUI_BIN_FOLDER:-bin}" 2> /dev/null && pwd -P) || return 1
    for exe in /proc/[0-9]*/exe; do
        path=$(readlink "${exe}" 2> /dev/null)
        # "(deleted)": a leftover of the version just replaced
        if [[ "${path}" == "${bin}/xray-"* && "${path}" != *" (deleted)" ]]; then
            basename "${exe%/exe}"
            return 0
        fi
    done
    return 1
}

# true when the process has a listener or a UDP socket; a core with every inbound switched off
# listens on its API's unix socket only
owns_socket() {
    local inodes
    inodes=$(for fd in "/proc/$1/fd/"*; do readlink "${fd}"; done 2> /dev/null | sed -n 's/^socket:\[\([0-9]*\)\]$/\1/p')
    [[ -n "${inodes}" ]] && awk 'FILENAME ~ /unix/ {if ($4 == "00010000") print $7; next}
            FILENAME ~ /udp/ || $4 == "0A" {print $10}' /proc/net/unix /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2> /dev/null \
        | grep -qxF "${inodes}"
}

# the cores the Core Manager runs beside Xray, one line per process
extra_cores() {
    # one by one: readlink of BusyBox takes a single file
    local exe
    for exe in /proc/[0-9]*/exe; do readlink "${exe}"; done 2> /dev/null | grep -F "${db_dir}/cores/releases/" | sort
}

# those that ran before the update and do not now
missing_cores() {
    comm -23 <(echo "${had_extra_cores}") <(extra_cores)
}

# A core that refuses its config or cannot take a port shows up for a moment on every retry,
# and a small server needs a while to load the geo files. So it must serve for ten seconds.
xray_stays() {
    local pid last="" seconds=0 _
    for _ in $(seq 1 90); do
        pid=$(xray_pid) || pid=""
        if [[ -n "${pid}" && "${pid}" == "${last}" ]] && owns_socket "${pid}"; then
            seconds=$((seconds + 1))
            ((seconds < 10)) || return 0
        else
            seconds=0
        fi
        last="${pid}"
        sleep 1
    done
    return 1
}

# the service manager says "started" for a panel that exits a moment later, so look for
# the listening panel and check it is still the same process some seconds on
healthy() {
    local port pid _
    port=$(panel_port)
    [[ "${port}" =~ ^[0-9]+$ ]] || return 1
    for _ in $(seq 1 30); do
        if pid=$(xui_pid) && port_is_listening "${port}"; then
            sleep 6
            # explicit status: a bare return inside the EXIT trap keeps the failure that fired it
            # by PID: helper processes run the same binary
            [[ "$(readlink "/proc/${pid}/exe" 2> /dev/null)" == "${xui_folder}/x-ui" ]] || return 1
            # a core that served before must serve again
            [[ -z "${had_xray}" ]] || xray_stays
            return $?
        fi
        sleep 1
    done
    return 1
}

# ---- state of the change in progress, undone by on_exit ----
work=""
armed="" # "update" or "fresh" while the system is half changed
had_folder=""
had_xray=""
had_extra_cores=""
had_sandbox=""
new_db=""
db_backup=""

# find -exec hides the failure of a single copy
copy_files() {
    local file
    while IFS= read -r -d '' file; do
        cp -p "${file}" "$2/" || return 1
    done < <(find "$1" -maxdepth 1 -type f -print0)
}

restore_database() {
    local suffix file
    [[ -n "${db_backup}" ]] || return 0
    # the new version may have rewritten the Core Manager's own files; releases and data stay
    if [[ -d "${db_backup}/cores" ]]; then
        copy_files "${db_backup}/cores" "${db_dir}/cores" || return 1
        while IFS= read -r -d '' file; do
            [[ -f "${db_backup}/cores/${file##*/}" ]] || rm -f "${file}" || return 1
        done < <(find "${db_dir}/cores" -maxdepth 1 -type f -print0)
    fi
    rm -f "${db}" "${db}-wal" "${db}-shm"
    for suffix in "" -wal -shm; do
        [[ ! -f "${db_backup}/x-ui.db${suffix}" ]] || cp -p "${db_backup}/x-ui.db${suffix}" "${db}${suffix}" || return 1
    done
}

rollback() {
    echo -e "${yellow}Putting the previous installation back...${plain}"
    panel_service stop > /dev/null 2>&1
    if [[ -z "${had_folder}" ]]; then
        rm -rf "${xui_folder}"
    elif [[ -d "${work}/old" ]]; then
        rm -rf "${xui_folder}"
        mv "${work}/old" "${xui_folder}" || return 1
    fi
    [[ -z "${new_db}" ]] || rm -f "${db}" "${db}-wal" "${db}-shm"
    [[ ! -f "${work}/unit.bak" ]] || cp -pf "${work}/unit.bak" "$(unit_path)" || return 1
    if [[ -f "${work}/sandbox.bak" ]]; then
        cp -pf "${work}/sandbox.bak" "$(sandbox_path)" || return 1
    elif [[ -z "${had_sandbox}" ]]; then
        rm -f "$(sandbox_path)"
    fi
    [[ ! -f "${work}/x-ui.sh.bak" ]] || put_file "${work}/x-ui.sh.bak" /usr/bin/x-ui 755 || return 1
    restore_database || return 1
    [[ "${release}" == "alpine" ]] || systemctl daemon-reload
    if [[ -n "${had_folder}" ]]; then
        panel_service start > /dev/null 2>&1 && healthy || return 1
    fi
    echo -e "${yellow}The previous version is back.${plain}"
}

# a failed first install leaves nothing behind, so running it again is a first install again
remove_fresh_install() {
    panel_service stop > /dev/null 2>&1
    if [[ "${release}" == "alpine" ]]; then
        rc-update del x-ui > /dev/null 2>&1
    else
        systemctl disable x-ui > /dev/null 2>&1
    fi
    rm -f "$(unit_path)" "$(sandbox_path)" /usr/bin/x-ui "${db}" "${db}-wal" "${db}-shm"
    rm -rf "${xui_folder}"
    [[ "${release}" == "alpine" ]] || systemctl daemon-reload
}

on_exit() {
    local status=$?
    trap - EXIT INT TERM HUP
    case "${armed}" in
        update)
            if ! rollback; then
                echo -e "${red}Rollback failed. The previous files are in ${work} and ${db_backup}.${plain}" >&2
                exit 1
            fi
            ;;
        fresh) remove_fresh_install ;;
    esac
    [[ -z "${work}" ]] || rm -rf "${work}"
    exit "${status}"
}

backup_database() {
    local suffix stamp
    [[ -f "${db}" ]] || return 0
    stamp=$(date +%Y%m%d-%H%M%S)
    local destination
    (umask 077 && mkdir -p "${db_dir}/backup") || return 1
    destination=$(mktemp -d "${db_dir}/backup/pre-update-${stamp}.XXXXXX") || return 1
    for suffix in "" -wal -shm; do
        [[ ! -f "${db}${suffix}" ]] || cp -p "${db}${suffix}" "${destination}/x-ui.db${suffix}" || return 1
    done
    if [[ -d "${db_dir}/cores" ]]; then
        (umask 077 && mkdir "${destination}/cores") || return 1
        copy_files "${db_dir}/cores" "${destination}/cores" || return 1
    fi
    db_backup="${destination}"
    echo -e "${green}Database backed up to ${db_backup}${plain}"
}

# Only for a database this run created: an existing login is never touched.
configure_new_panel() {
    local config_username config_password config_webBasePath config_port config_confirm settings
    config_username=$(gen_random_string 10)
    config_password=$(gen_random_string 10)
    config_webBasePath=$(gen_random_string 18)
    [[ ${#config_username} -ge 8 && ${#config_password} -ge 8 && ${#config_webBasePath} -ge 8 ]] \
        || fail "Could not generate random credentials (is openssl installed?)."

    config_port=""
    if [[ -t 0 ]]; then
        read -rp "Would you like to customize the Panel Port settings? (If not, a random port will be applied) [y/n]: " config_confirm
        if [[ "${config_confirm}" == "y" || "${config_confirm}" == "Y" ]]; then
            while read -rp "Please set up the panel port: " config_port && ! is_usable_port "${config_port}"; do
                echo -e "${red}Give a free port between 1 and 65535, other than 2096.${plain}"
            done
        fi
    fi
    is_usable_port "${config_port}" || config_port=$(random_port)
    echo -e "${yellow}Your Panel Port is: ${config_port}${plain}"

    "${xui_folder}/x-ui" setting -username "${config_username}" -password "${config_password}" \
        -port "${config_port}" -webBasePath "${config_webBasePath}" > /dev/null || fail "Could not save the settings."
    # nothing subscribes to a new panel yet, so its default paths can go
    "${xui_folder}/x-ui" setting -randomSubPaths | grep -qx "Subscription paths set" || fail "Could not set the subscription paths."
    # the command reports a failure only in its text
    settings=$("${xui_folder}/x-ui" setting -show true)
    grep -qx "hasDefaultCredential: false" <<< "${settings}" && grep -qx "port: ${config_port}" <<< "${settings}" \
        || fail "The new login and port were not saved."

    new_username="${config_username}"
    new_password="${config_password}"
    new_port="${config_port}"
    new_path="${config_webBasePath}"
}

# the public address, IPv4 first; an IPv6-only server has only the second kind
server_address() {
    local url ip
    for url in https://api4.ipify.org https://ipv4.icanhazip.com https://v4.api.ipinfo.io/ip https://4.ident.me \
        https://api6.ipify.org https://ipv6.icanhazip.com https://6.ident.me; do
        ip=$(curl -fs --max-time 3 "${url}" 2> /dev/null | tr -d '[:space:]')
        is_ip "${ip}" && echo "${ip}" && return 0
    done
    return 1
}

# an IPv6 address needs brackets in a URL
url_host() {
    if is_ipv6 "$1"; then echo "[$1]"; else echo "$1"; fi
}

# A new panel that got no certificate must not be served in the clear to the whole internet.
keep_private_without_certificate() {
    local cert answer
    cert=$("${xui_folder}/x-ui" setting -getCert true | awk -F': ' '/^cert:/ {print $2}')
    [[ -z "${cert}" && -z "${listen_all}" ]] || return 0
    if [[ -t 0 ]]; then
        read -rp "No certificate. Listen on 127.0.0.1 only (SSH tunnel or reverse proxy on this server)? [Y/n]: " answer
        [[ "${answer}" != "n" && "${answer}" != "N" ]] || return 0
    fi
    "${xui_folder}/x-ui" setting -listenIP 127.0.0.1 > /dev/null
    "${xui_folder}/x-ui" setting -getListen true | grep -qx "listenIP: 127.0.0.1" \
        || fail "Could not set the panel to listen on 127.0.0.1."
    echo -e "${yellow}The panel listens on 127.0.0.1 only. From your computer:${plain}"
    echo -e "  ssh -L ${new_port}:127.0.0.1:${new_port} root@${SSL_HOST:-SERVER-ADDRESS}"
    echo -e "  then open http://127.0.0.1:${new_port}/${new_path}"
    echo -e "To open it to every address instead: ${xui_folder}/x-ui setting -listenIP 0.0.0.0, then x-ui restart"
    SSL_HOST="127.0.0.1"
}

show_login() {
    local scheme=http cert
    cert=$("${xui_folder}/x-ui" setting -getCert true | awk -F': ' '/^cert:/ {print $2}')
    [[ -z "${cert}" ]] || scheme=https
    echo ""
    echo -e "${green}═══════════════════════════════════════════${plain}"
    echo -e "${green}Username:    ${new_username}${plain}"
    echo -e "${green}Password:    ${new_password}${plain}"
    echo -e "${green}Port:        ${new_port}${plain}"
    echo -e "${green}WebBasePath: ${new_path}${plain}"
    echo -e "${green}Access URL:  ${scheme}://$(url_host "${SSL_HOST:-SERVER-ADDRESS}"):${new_port}/${new_path}${plain}"
    echo -e "${green}═══════════════════════════════════════════${plain}"
    echo -e "${yellow}Save these credentials now; they are not shown again.${plain}"
    [[ -n "${cert}" ]] || echo -e "${yellow}No certificate is set: the panel speaks plain HTTP.${plain}"
}

install_x-ui() {
    local package server_ip

    load_env_file
    # not local: the exit handler needs them
    db_dir="${XUI_DB_FOLDER:-/etc/x-ui}"
    db="${db_dir}/x-ui.db"
    [[ -f "${db}" ]] || new_db=1
    [[ ! -d "${xui_folder}" ]] || had_folder=1
    if [[ -n "${update_only}" && ! -x "${xui_folder}/x-ui" ]]; then
        fail "x-ui is not installed, there is nothing to update."
    fi

    mkdir -p "${xui_folder%/*}"
    # beside the target, so that the swap below is a rename
    work=$(mktemp -d "${xui_folder%/*}/.x-ui-install.XXXXXX") || fail "Could not create a staging folder."
    trap on_exit EXIT
    trap 'exit 130' INT TERM HUP

    if [[ -f "${source_arg}" ]]; then
        package="${source_arg}"
    else
        [[ "${source_arg}" != *.tar.gz ]] || fail "No such file: ${source_arg}"
        download_release "${source_arg}" "${work}"
        package="${work}/x-ui-linux-$(arch).tar.gz"
    fi

    verify_checksum "${package}"
    [[ -n "${had_folder}" ]] || install_base
    stage_package "${package}"

    echo -e "${green}Installing x-ui ${new_version}...${plain}"
    if [[ -z "${had_folder}" && -n "${new_db}" ]]; then
        armed=fresh
    else
        ! xray_pid > /dev/null || had_xray=1
        had_extra_cores=$(extra_cores)
        [[ ! -f "$(sandbox_path)" ]] || had_sandbox=1
        panel_service stop > /dev/null 2>&1
        if xui_pid >/dev/null; then fail "The panel is still running. Stop it before upgrading."; fi
        armed=update
        backup_database || fail "Could not back up the database."
        [[ ! -f "$(unit_path)" ]] || cp -p "$(unit_path)" "${work}/unit.bak" || fail "Could not save the service file."
        [[ ! -f "$(sandbox_path)" ]] || cp -p "$(sandbox_path)" "${work}/sandbox.bak" || fail "Could not save the sandbox settings."
        [[ ! -f /usr/bin/x-ui ]] || cp -p /usr/bin/x-ui "${work}/x-ui.sh.bak" || fail "Could not save /usr/bin/x-ui."
    fi

    if [[ -d "${xui_folder}" ]]; then
        # files added by hand (own geo files, the running config) stay; the package's own win
        keep_added_files "${xui_folder}" "${work}/x-ui" || fail "Could not keep the files added to ${xui_folder}."
        mv "${xui_folder}" "${work}/old" || fail "Could not move the old installation aside."
    fi
    mv "${work}/x-ui" "${xui_folder}" || fail "Could not put the new files in place."
    put_file "${xui_folder}/x-ui.sh" /usr/bin/x-ui 755 || fail "Could not install /usr/bin/x-ui."
    mkdir -p /var/log/x-ui
    install_service || fail "Could not install the service."
    install_sandbox || fail "Could not install the service sandbox."
    cd "${xui_folder}" || fail "Could not enter ${xui_folder}."

    if [[ -n "${new_db}" ]]; then
        configure_new_panel
        server_ip=$(server_address)
        SSL_HOST="${server_ip}"
        if [[ -z "${no_ssl}" && -t 0 && -n "${server_ip}" ]]; then
            prompt_and_setup_ssl "${new_port}" "${new_path}" "${server_ip}"
        fi
        keep_private_without_certificate
    fi
    ./x-ui migrate || fail "Database migration failed."
    # configured IP limits are never cleared here; without the jail the panel only reports them
    if [[ "${fail2ban}" == 1 ]]; then
        bash /usr/bin/x-ui setup-fail2ban \
            || echo -e "${yellow}Fail2ban is not ready. Check the 3x-ipl jail.${plain}"
    fi

    panel_service restart > /dev/null 2>&1
    healthy || fail "The panel or its Xray core did not start. See: journalctl -u x-ui, or /var/log/x-ui."
    armed=""
    if [[ -n "${had_extra_cores}" ]]; then
        local _ missing
        for _ in $(seq 1 30); do
            missing=$(missing_cores)
            [[ -n "${missing}" ]] || break
            sleep 1
        done
        [[ -z "${missing}" ]] || echo -e "${yellow}These cores ran before the update and are not running yet. Check the Core Manager tab:\n${missing}${plain}"
    fi

    # Etckeeper compatibility
    if [ -d "/etc/.git" ] && ! grep -qs "x-ui/x-ui.db" /etc/.gitignore; then
        printf '\nx-ui/x-ui.db\nx-ui/backup/\n' >> /etc/.gitignore
    fi

    echo -e "${green}x-ui ${new_version} is installed and running.${plain}"
    if [[ -n "${new_db}" ]]; then
        show_login
    else
        "${xui_folder}/x-ui" setting -show true
        echo -e "${green}The login, port, path and certificate were not changed.${plain}"
    fi
    echo -e "Run ${blue}x-ui${plain} for the management menu."
}

install_x-ui
