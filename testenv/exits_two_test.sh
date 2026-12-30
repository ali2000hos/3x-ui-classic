#!/bin/sh
# exits_two_test.sh <dir with x-ui and bin/> <image with python3, openssl, iproute2>
set -eu
app=$(cd "$1" && pwd); image=$2; here=$(cd "$(dirname "$0")" && pwd); id=x2$$; shared=$(mktemp -d)
clean() { docker rm -f $id-world $id-de $id-ir >/dev/null 2>&1 || true; docker network rm $id >/dev/null 2>&1 || true; rm -rf "$shared"; }
trap clean EXIT INT TERM
docker network create --internal --subnet 45.67.89.0/24 $id >/dev/null
on() { name=$1; shift; docker run --name $id-$name --network $id --network-alias $name.test -v "$app":/app:ro -v "$here":/t:ro -v "$shared":/s "$@"; }
docker run --rm -v "$app":/app:ro -v "$here":/t:ro -v "$shared":/s "$image" python3 /t/exits_two_test.py prep
on world -d --ip 45.67.89.30 "$image" python3 /t/exits_two_test.py world >/dev/null
on de -d --ip 45.67.89.10 -e XUI_INIT_USERNAME=labadmin -e XUI_INIT_PASSWORD=labpass-only-local "$image" sh -c 'cp -r /app /usr/local/x-ui; cd /usr/local/x-ui; exec ./x-ui' >/dev/null
on ir --ip 45.67.89.20 --memory 512m --cap-add NET_ADMIN "$image" timeout 420 python3 -u /t/exits_two_test.py /app
