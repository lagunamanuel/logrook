#!/bin/bash
# Run from the repository root with an image name and the downloaded .deb.
set -euo pipefail

if [[ $# != 2 || ! -f $2 ]]; then
    echo "Usage: $0 IMAGE PACKAGE.deb" >&2
    exit 2
fi

container=$(docker run -d -e DEBIAN_FRONTEND=noninteractive "$1" sleep infinity)
trap 'docker rm -f "$container" >/dev/null' EXIT
docker cp "$2" "$container:/tmp/logrook.deb"
docker cp debian/tests/smoke "$container:/tmp/smoke"
docker exec "$container" sh -ec '
    cat /etc/os-release
    # Minimal images can exclude documentation during unpacking.
    echo "path-include=/usr/share/man/man1/logrook.1.gz" > /etc/dpkg/dpkg.cfg.d/zz-logrook
    apt-get update -qq
    apt-get install -y --no-install-recommends man-db /tmp/logrook.deb
    dpkg-query -W logrook python3 python3-requests
    test "$(command -v logrook)" = /usr/bin/logrook
'

docker network disconnect bridge "$container"
docker exec -u nobody "$container" /tmp/smoke
docker exec "$container" sh -ec '
    apt-get purge -y logrook
    test ! -e /usr/bin/logrook
    test ! -e /usr/share/man/man1/logrook.1.gz
    test ! -e /usr/share/logrook/examples/auth.log
'
