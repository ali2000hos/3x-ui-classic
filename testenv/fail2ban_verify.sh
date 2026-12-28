#!/bin/bash
# Run only in an isolated disposable panel container with networking disabled.
set -eu
[[ -f /.dockerenv && ! -S /run/fail2ban/fail2ban.sock ]] || exit 2
cd "$(dirname "$0")/.."
export XUI_MAIN_FOLDER=/app XUI_DOCKER_IP_LIMIT=true XUI_PORT=2033 XUI_SSH_PORTS=2222
bash ./x-ui.sh configure-fail2ban-jail
fail2ban-client -t
action=/etc/fail2ban/action.d/3x-ipl.conf
grep -qx 'exemptports = 22,2222,2033' "$action"
grep -qx 'maxretry=1' /etc/fail2ban/jail.d/3x-ipl.conf
for proto in tcp udp; do
    grep -q -- "-p $proto -m multiport ! --dports <exemptports>" "$action"
done
