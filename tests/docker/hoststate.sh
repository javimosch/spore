#!/bin/sh
# What this machine's own Docker looks like. Read only. Compare before and after
# the Docker group: the two outputs must be identical.
echo "service: $(systemctl is-active docker) pid $(systemctl show -p MainPID --value docker) since $(systemctl show -p ActiveEnterTimestamp --value docker)"
echo "images: $(docker images -aq --no-trunc | sort | sha256sum | cut -c1-16) count $(docker images -aq | wc -l)"
echo "containers: $(docker ps -aq --no-trunc | sort | sha256sum | cut -c1-16) count $(docker ps -aq | wc -l)"
echo "volumes: $(docker volume ls -q | sort | sha256sum | cut -c1-16) count $(docker volume ls -q | wc -l)"
echo "networks: $(docker network ls --format '{{.Name}} {{.ID}}' | sort | sha256sum | cut -c1-16)"
echo "config: $(find /etc/docker /etc/containerd /etc/default/docker -type f ! -name key.json 2>/dev/null | sort | xargs -r sha256sum | sha256sum | cut -c1-16)"
echo "programs: $(sha256sum /usr/bin/dockerd /usr/bin/docker /usr/bin/containerd /usr/bin/containerd-shim-runc-v2 /usr/sbin/runc /usr/bin/docker-init | sha256sum | cut -c1-16)"
echo "packages: $(dpkg-query -W -f='${Package} ${Version}\n' | sha256sum | cut -c1-16) count $(dpkg-query -W | wc -l)"
