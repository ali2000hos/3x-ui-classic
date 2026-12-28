#!/bin/sh

# Start fail2ban
[ $XUI_ENABLE_FAIL2BAN == "true" ] && fail2ban-client -x start

# acme.sh (installed by the panel's SSL menu) renews from a root crontab entry, which is
# lost when the container is recreated, and nothing started crond.
if [ -f /root/.acme.sh/acme.sh ]; then
    /root/.acme.sh/acme.sh --install-cronjob > /dev/null 2>&1
    crond
fi

# Run x-ui
exec /app/x-ui
