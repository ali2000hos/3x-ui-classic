#!/bin/sh

# Start fail2ban
if [ "${XUI_ENABLE_FAIL2BAN:-}" = true ]; then
    if [ "${XUI_DOCKER_IP_LIMIT:-}" = true ]; then
        XUI_MAIN_FOLDER=/app bash /usr/bin/x-ui configure-fail2ban-jail || exit 1
    fi
    fail2ban-client -x start
fi

# acme.sh (installed by the panel's SSL menu) renews from a root crontab entry, which is
# lost when the container is recreated, and nothing started crond.
if [ -f /root/.acme.sh/acme.sh ]; then
    /root/.acme.sh/acme.sh --install-cronjob > /dev/null 2>&1
    crond
fi

# Run x-ui
exec /app/x-ui
