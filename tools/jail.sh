#!/bin/sh
# jail.sh --netns PID [--allow IP:PORT]... [--port25] [--deny CIDR]... [--dns IP]
#         -- SPORE ARGS...
# Only TCP leaves the namespace; --dns also lets UDP reach that address, port 53.
# Installs tools/jail.nft in the network namespace of PID, then runs spore there
# without CAP_NET_ADMIN, so it cannot change the rules. Run it as root from the
# host's namespace: the addresses seen HERE are blocked too. It does not connect
# the namespace to anything. This is not a sandbox: spore is still root.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
# one typed error line, as spore writes them: 80 bad arguments, 94 setup failed
fail() { # CODE TYPE MESSAGE
    printf '{"ok":false,"error":{"code":%s,"type":"%s","message":"%s","recoverable":false,"suggestions":["see the usage at the top of tools/jail.sh"]}}\n' \
        "$1" "$2" "$(printf 'jail.sh: %s' "$3" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g')" >&2
    exit "$1"
}
die() { fail 80 invalid_argument "$*"; }
broke() { fail 94 setup_error "$*"; }
octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
ip="($octet\\.){3}$octet"
match() { printf '%s\n' "$1" | grep -qxE "$2" && [ "$(printf '%s\n' "$1" | wc -l)" = 1 ]; }

pid='' allow='' deny='' dns='' port25=0
while [ $# -gt 0 ]; do
    case $1 in
        --netns) pid=${2:-}; shift 2 ;;
        --allow) match "${2:-}" "$ip:[1-9][0-9]{0,4}" || die "--allow takes IP:PORT, not '${2:-}'"
                 allow="$allow ${2}"; shift 2 ;;
        --deny) match "${2:-}" "$ip/(3[0-2]|[12]?[0-9])" || die "--deny takes A.B.C.D/N, not '${2:-}'"
                deny="$deny $2"; shift 2 ;;
        --port25) port25=1; shift ;;
        --dns) match "${2:-}" "$ip" || die "--dns takes an IPv4 address, not '${2:-}'"
               [ -z "$dns" ] || die "only one --dns"
               dns=$2; shift 2 ;;
        --) shift; break ;;
        *) die "unknown option $1" ;;
    esac
done
match "$pid" '[1-9][0-9]*' || die "--netns PID is required"
[ $# -gt 0 ] || die "no command after --"
theirs=$(readlink "/proc/$pid/ns/net") || broke "cannot see the namespace of $pid"
ours=$(readlink /proc/self/ns/net) || broke "cannot see this namespace"
# never install these rules in the caller's own firewall
[ "$theirs" != "$ours" ] || die "process $pid is in this network namespace, not one of its own"

addresses() { "$@" ip -4 -o addr show | awk '{ split($4, a, "/"); print a[1] }'; }
outside=$(addresses env) || broke "cannot read the host's addresses"
[ -n "$outside" ] || broke "no host address found"
inside=$(addresses nsenter -t "$pid" -n) || broke "cannot read the namespace's addresses"

rules=$(mktemp) || broke "no temporary file"
trap 'rm -f "$rules"' EXIT
cat "$here/jail.nft" > "$rules" || broke "cannot read jail.nft"
for a in $outside $inside; do
    case $a in 127.*) continue ;; esac
    echo "add element inet spore_jail hostaddr { $a }" >> "$rules"
done
for a in $deny; do echo "add element inet spore_jail hostaddr { $a }" >> "$rules"; done
for a in $allow; do echo "add element inet spore_jail exceptions { ${a%:*} . ${a##*:} }" >> "$rules"; done
if [ $port25 = 1 ]; then echo "add element inet spore_jail open_ports { 25 }" >> "$rules"; fi
if [ -n "$dns" ]; then echo "add element inet spore_jail resolver { $dns . 53 }" >> "$rules"; fi
nsenter -t "$pid" -n nft -f "$rules" || broke "the rules could not be installed: spore is not started"
rm -f "$rules"
trap - EXIT

# with --net-public, spore is told the addresses only this side can see
public=0
for a in "$@"; do if [ "$a" = --net-public ]; then public=1; fi; done
if [ $public = 1 ]; then
    for a in $outside; do
        case $a in 127.*) continue ;; esac
        set -- "$@" --tcp-deny "$a/32"
    done
fi
exec nsenter -t "$pid" -n setpriv --bounding-set=-net_admin --inh-caps=-net_admin -- "$@"
