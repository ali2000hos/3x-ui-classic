#!/bin/bash
# Installer scenarios. Run as root inside a THROWAWAY container (systemd or OpenRC) with a package
# from scripts/package.sh: it installs, breaks and removes the panel.
#   bash install_test.sh /pkg/x-ui-linux-ARCH.tar.gz
pkg="$1"
[[ -f "${pkg}" && -e /.dockerenv ]] || { echo "usage (in a container only): $0 PACKAGE.tar.gz" >&2; exit 2; }
failed=0
check() { # description, command...
    if "${@:2}" > /dev/null 2>&1; then echo "ok   $1"; else
        echo "FAIL $1"
        failed=1
    fi
}
pid() {
    local p
    for p in /proc/[0-9]*/exe; do
        [[ "$(readlink "$p" 2> /dev/null)" == /usr/local/x-ui/x-ui ]] && basename "${p%/exe}" && return 0
    done
    return 1
}
setting() { /usr/local/x-ui/x-ui setting "$@"; }
state() { setting -show true; setting -getListen true; setting -getCert true; }
login() { # user password
    local port path
    port=$(setting -show true | awk '/^port:/ {print $2}')
    path=$(setting -show true | awk '/^webBasePath:/ {print $2}')
    curl -s --max-time 5 -c /tmp/jar "http://127.0.0.1:${port}${path}" -o /tmp/page
    local csrf
    csrf=$(grep -o 'name="csrf-token" content="[^"]*"' /tmp/page | sed 's/.*content="//; s/"//')
    curl -s --max-time 5 -b /tmp/jar -H "X-CSRF-Token: ${csrf}" -H "X-Requested-With: XMLHttpRequest" \
        --data-urlencode "username=$1" --data-urlencode "password=$2" "http://127.0.0.1:${port}${path}login" \
        | grep -q '"success":true'
}
wipe() {
    systemctl disable --now x-ui > /dev/null 2>&1 || { rc-service x-ui stop; rc-update del x-ui; } > /dev/null 2>&1
    rm -rf /usr/local/x-ui /etc/x-ui /etc/systemd/system/x-ui.service /etc/systemd/system/x-ui.service.d /etc/init.d/x-ui /usr/bin/x-ui
    systemctl daemon-reload > /dev/null 2>&1
}

work=$(mktemp -d)
cp "${pkg}" "${pkg}.sha256" "${work}/"
name=$(basename "${pkg}")
good="${work}/${name}"
tar -xzf "${good}" -C "${work}"
installer="${work}/x-ui/install.sh"
# a package whose panel is replaced by a script: make DIR VERSION BODY
fake() {
    local dir="${work}/$1"
    mkdir -p "${dir}"
    tar -xzf "${good}" -C "${dir}"
    printf '#!/bin/sh\n[ "$1" = -v ] && { echo %s; exit 0; }\n%s\n' "$2" "$3" > "${dir}/x-ui/x-ui"
    tar -czf "${dir}/${name}" -C "${dir}" x-ui
    (cd "${dir}" && sha256sum "${name}" > "${name}.sha256")
}
fake v3 3.0.0 'exit 0'
fake v28 2.8.9 'exit 0'
fake crash 2.9.9 'if [ "$1" = migrate ]; then echo junk > /etc/x-ui/x-ui.db; echo junk > /etc/x-ui/cores/state-test; exit 0; fi; exit 1'
mkdir "${work}/nocore"
tar -xzf "${good}" -C "${work}/nocore"
for core in "${work}"/nocore/x-ui/bin/xray-linux-*; do printf '#!/bin/sh\nexit 1\n' > "${core}"; done
tar -czf "${work}/nocore/${name}" -C "${work}/nocore" x-ui
(cd "${work}/nocore" && sha256sum "${name}" > "${name}.sha256")
fake nomigrate 2.9.9 'echo junk > /etc/x-ui/x-ui.db; exit 1'

wipe
echo "== new install without a terminal"
bash "${installer}" --no-fail2ban "${good}" < /dev/null > "${work}/out" 2>&1
check "installs" test $? -eq 0
check "panel is running" pid
user=$(awk '/Username:/ {print $2}' "${work}/out" | sed 's/\x1b\[[0-9;]*m//g')
pass=$(awk '/Password:/ {print $2}' "${work}/out" | sed 's/\x1b\[[0-9;]*m//g')
check "printed login works" login "${user}" "${pass}"
check "admin/admin does not" bash -c "! grep -q 'hasDefaultCredential: true' <<< '$(setting -show true)'"
check "no certificate: 127.0.0.1 only" grep -qx "listenIP: 127.0.0.1" <<< "$(setting -getListen true)"
check "menu script installed" test -x /usr/bin/x-ui
check "no sandbox unless asked" test ! -e /etc/systemd/system/x-ui.service.d/10-xui-sandbox.conf

before=$(state)
mkdir -p /usr/local/x-ui/bin/mine
echo keep > /usr/local/x-ui/bin/mine/custom.dat
old_pid=$(pid)

echo "== refused packages leave the running panel alone"
cp "${good}" "${work}/bad.tar.gz"
echo "$(printf '0%.0s' {1..64})  bad.tar.gz" > "${work}/bad.tar.gz.sha256"
check "wrong checksum refused" bash -c "! bash '${installer}' --no-fail2ban '${work}/bad.tar.gz'"
rm "${work}/bad.tar.gz.sha256"
check "missing checksum refused" bash -c "! bash '${installer}' --no-fail2ban '${work}/bad.tar.gz'"
check "version 3 refused" bash -c "! bash '${installer}' --no-fail2ban '${work}/v3/${name}'"
check "version 2.8 refused" bash -c "! bash '${installer}' --no-fail2ban '${work}/v28/${name}'"
check "same process still running" test "$(pid)" = "${old_pid}"

echo "== failed updates are rolled back"
mkdir -p /etc/x-ui/cores
echo keep > /etc/x-ui/cores/state-test
check "crashing panel: update fails" bash -c "! bash '${installer}' --no-fail2ban '${work}/crash/${name}'"
check "old version is back" test "$(/usr/local/x-ui/x-ui -v)" = 2.9.4
check "old panel is running" pid
check "database is back" login "${user}" "${pass}"
check "settings unchanged" test "$(state)" = "${before}"
check "Core Manager state is back" grep -qx keep /etc/x-ui/cores/state-test
check "core that does not start: update fails" bash -c "! bash '${installer}' --no-fail2ban '${work}/nocore/${name}'"
check "old core is running" bash -c 'for p in /proc/[0-9]*/exe; do readlink "$p"; done | grep -q "^/usr/local/x-ui/bin/xray-"'
mkdir "${work}/shim"
printf '#!/bin/sh\ncase "$*" in *cores/state-test*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v cp)" > "${work}/shim/cp"
chmod +x "${work}/shim/cp"
check "incomplete backup: update fails" bash -c "! PATH='${work}/shim:${PATH}' bash '${installer}' --no-fail2ban '${good}'"
check "Core Manager state is still there" grep -qx keep /etc/x-ui/cores/state-test
check "old panel is running" pid
check "failed migration: update fails" bash -c "! bash '${installer}' --no-fail2ban '${work}/nomigrate/${name}'"
check "database is back" login "${user}" "${pass}"
check "a backup was kept" bash -c 'ls /etc/x-ui/backup/*/x-ui.db'
check "no staging folder left" bash -c '! ls -d /usr/local/.x-ui-install.*'

echo "== update"
# a core of the Core Manager that goes away with the old panel
mkdir -p /etc/x-ui/cores/releases/test
cp /usr/local/x-ui/bin/xray-linux-* /etc/x-ui/cores/releases/test/core
echo '{"outbounds":[{"protocol":"freedom"}]}' > "${work}/core.json"
/etc/x-ui/cores/releases/test/core run -c "${work}/core.json" > /dev/null 2>&1 &
core_pid=$!
(old_pid=$(pid); while kill -0 "${old_pid}"; do sleep 0.2; done; kill "${core_pid}") 2> /dev/null &
bash /usr/local/x-ui/update.sh --no-fail2ban "${good}" < /dev/null > "${work}/out" 2>&1
check "updates" test $? -eq 0
check "names the core that did not come back" grep -q ^/etc/x-ui/cores/releases/test/core "${work}/out"
rm -r /etc/x-ui/cores/releases/test
check "login kept" login "${user}" "${pass}"
check "settings unchanged" test "$(state)" = "${before}"
check "hand-added file kept" grep -qx keep /usr/local/x-ui/bin/mine/custom.dat

echo "== folders set in the panel's own .env"
service_do() { systemctl "$1" x-ui > /dev/null 2>&1 || rc-service x-ui "$1" > /dev/null 2>&1; }
service_do stop
mv /etc/x-ui /srv/panel-data
mv /usr/local/x-ui/bin /srv/panel-bin
printf 'XUI_DB_FOLDER=/srv/panel-data\nXUI_BIN_FOLDER="/srv/panel-bin"\n' > /usr/local/x-ui/.env
service_do start
sleep 8
check "the same login" env XUI_DB_FOLDER=/srv/panel-data bash -c "$(declare -f setting login); login '${user}' '${pass}'"
bash /usr/local/x-ui/update.sh --no-fail2ban "${good}" < /dev/null > "${work}/out" 2>&1
check "updates" test $? -eq 0
check "no second database" test ! -e /etc/x-ui/x-ui.db
check "its own database was backed up" grep -q 'backed up to /srv/panel-data/' "${work}/out"
service_do stop
rm -rf /etc/x-ui /srv/panel-bin
mv /srv/panel-data /etc/x-ui
rm -f /usr/local/x-ui/.env
service_do start

echo "== reinstall over a kept database"
rm -rf /usr/local/x-ui
bash "${installer}" --no-fail2ban "${good}" < /dev/null > "${work}/out" 2>&1
check "installs" test $? -eq 0
check "login kept" login "${user}" "${pass}"
check "settings unchanged" test "$(state)" = "${before}"

echo "== failed first install leaves nothing"
wipe
check "install fails" bash -c "! bash '${installer}' --no-fail2ban '${work}/crash/${name}' < /dev/null"
check "no panel folder, database or unit" bash -c '[ ! -e /usr/local/x-ui ] && [ ! -e /etc/x-ui/x-ui.db ] && [ ! -e /etc/systemd/system/x-ui.service ] && [ ! -e /etc/init.d/x-ui ]'

echo "== --listen-all"
wipe
bash "${installer}" --no-fail2ban --no-ssl --listen-all "${good}" < /dev/null > "${work}/out" 2>&1
check "installs" test $? -eq 0
check "listens on every address" grep -qx "listenIP: " <<< "$(setting -getListen true)"

if command -v script > /dev/null && script --version 2>&1 | grep -q util-linux; then
    echo "== with a terminal: bad ports are asked again, skip SSL, stay private"
    wipe
    # y: choose a port; three bad ones; a good one; 4: skip SSL; Enter: 127.0.0.1 only
    { sleep 8; printf 'y\n'; sleep 1; printf '0\n'; sleep 1; printf '70000\n'; sleep 1; printf 'abc\n'; sleep 1
      printf '23456\n'; sleep 15; printf '4\n'; sleep 2; printf '\n'; sleep 20; } \
        | script -qfec "bash '${installer}' --no-fail2ban '${good}'" /dev/null > "${work}/out" 2>&1
    check "asked again three times" test "$(grep -o 'Give a free port' "${work}/out" | wc -l)" -eq 3
    check "chosen port" grep -qx "port: 23456" <<< "$(setting -show true)"
    check "127.0.0.1 only" grep -qx "listenIP: 127.0.0.1" <<< "$(setting -getListen true)"
    check "panel is running" pid
fi

echo "== download from GitHub (curl replaced: nothing leaves the container)"
wipe
mkdir -p "${work}/stub"
cat > "${work}/stub/curl" << STUB
#!/bin/sh
echo "\$@" >> "${work}/argv"
out="" url="" prev=""
for a in "\$@"; do
    [ "\$prev" = -o ] && out=\$a
    case \$a in https://*) url=\$a ;; esac
    prev=\$a
done
case \$url in
    https://api.github.com/*) cat > "${work}/stdin.\$\$" ;;
    *) exit 7 ;;
esac
api=https://api.github.com/repos/ali2000hos/3x-ui-classic/releases
case \$url in
    \$api/latest | \$api/tags/v2.9.4)
        printf '{"tag_name":"v2.9.4","assets":[{"name":"${name}","url":"%s/assets/1"},{"name":"${name}.sha256","url":"%s/assets/2"}]}' \$api \$api ;;
    \$api/assets/1) cp "${good}" "\$out" ;;
    \$api/assets/2) cp "${good}.sha256" "\$out" ;;
    *) exit 22 ;;
esac
STUB
chmod +x "${work}/stub/curl"
if command -v jq > /dev/null; then
    PATH="${work}/stub:${PATH}" GITHUB_TOKEN=ghp_TESTTOKEN123 bash "${installer}" --no-fail2ban < /dev/null > "${work}/out" 2>&1
    check "latest release installs" test $? -eq 0
    check "token sent on stdin" bash -c "grep -q 'Authorization: Bearer ghp_TESTTOKEN123' '${work}'/stdin.*"
    check "token in no argument" bash -c "! grep -q TESTTOKEN '${work}/argv'"
    check "token not printed" bash -c "! grep -q TESTTOKEN '${work}/out'"
    check "token on no disk file of the panel" bash -c '! grep -rq TESTTOKEN /usr/local/x-ui /etc/x-ui /var/log/x-ui'
    check "asset asked as a file" grep -q 'Accept: application/octet-stream' "${work}/argv"
    PATH="${work}/stub:${PATH}" bash /usr/local/x-ui/update.sh --no-fail2ban v2.9.4 < /dev/null > "${work}/out" 2>&1
    check "update by tag without a token" test $? -eq 0
    check "unknown tag fails" bash -c "! PATH='${work}/stub:${PATH}' bash /usr/local/x-ui/update.sh --no-fail2ban v9"
    check "nothing asked of upstream" bash -c "! grep -qi mhsanaei '${work}/argv'"
fi

if [[ -d /run/systemd/system ]]; then
    echo "== sandbox"
    wipe
    bash "${installer}" --no-fail2ban --sandbox "${good}" < /dev/null > "${work}/out" 2>&1
    check "installs" test $? -eq 0
    check "sandbox is applied" grep -qx "NoNewPrivileges=yes" <<< "$(systemctl show x-ui -p NoNewPrivileges)"
    check "/usr is read-only to the panel" grep -qx "ProtectSystem=full" <<< "$(systemctl show x-ui -p ProtectSystem)"
    check "panel is running" pid
    # Issue and renew a local test certificate outside the sandbox, as the
    # management CLI does. Both the key and fail2ban log must be usable inside.
    certdir=$(mktemp -d /root/x-ui-cert.XXXXXX) || exit 1
    sandbox_fixture() {
        openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
            -keyout "$certdir/key.pem" -out "$certdir/cert.pem" || return 1
        setting -webCert "$certdir/cert.pem" -webCertKey "$certdir/key.pem" || return 1
        systemctl restart x-ui || return 1
        local port
        port=$(setting -show true | awk '/^port:/ {print $2}')
        curl -ksS --retry 5 --retry-connrefused --max-time 5 "https://127.0.0.1:$port/" >/dev/null || return 1
        local props=() line
        while IFS= read -r line; do
            [[ "$line" == *=* && "$line" != '#'* ]] && props+=("--property=$line")
        done < /etc/systemd/system/x-ui.service.d/10-xui-sandbox.conf
        systemd-run --wait --pipe "${props[@]}" /bin/sh -ec '
            test -r "$1/key.pem" && ! test -w "$1/key.pem" || exit 1
            touch /var/log/x-ui/3xipl.log
            if test -S /run/fail2ban/fail2ban.sock; then fail2ban-client ping; fi
        ' sh "$certdir"
    }
    check "sandbox permits TLS and the fail2ban log" sandbox_fixture
    bash /usr/local/x-ui/update.sh --no-fail2ban "${good}" < /dev/null > "${work}/out" 2>&1
    check "update keeps the sandbox" test -f /etc/systemd/system/x-ui.service.d/10-xui-sandbox.conf
    check "certificate renewal after update" sandbox_fixture
    check "x-ui sandbox off" bash -c '/usr/bin/x-ui sandbox off && test ! -e /etc/systemd/system/x-ui.service.d/10-xui-sandbox.conf'
    check "x-ui sandbox on" bash -c '/usr/bin/x-ui sandbox on && systemctl is-active x-ui'
    rm -rf "$certdir"
fi

wipe
rm -rf "${work}"
[[ ${failed} -eq 0 ]] && echo "ALL PASSED" || echo "SOME CHECKS FAILED"
exit ${failed}
