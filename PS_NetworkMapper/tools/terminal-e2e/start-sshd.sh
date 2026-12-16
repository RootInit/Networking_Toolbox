#!/bin/bash
# Starts a throwaway OpenSSH sshd for the terminal end-to-end tests (Linux, as root, test-only):
#   start-sshd.sh <work dir> <listen address> <port> <user> <password> [rotate-host-key]
# The user is created when missing (a locked-down test account whose only "shell" is fake-junos.sh,
# forced by ForceCommand). Prints the sshd PID. Stop it with: kill "$(cat <work dir>/sshd.pid)".
set -euo pipefail
work="$1"; addr="$2"; port="$3"; user="$4"; pass="$5"; rotate="${6:-}"
here="$(cd "$(dirname "$0")" && pwd)"
sshd_bin="$(command -v sshd || echo /usr/sbin/sshd)"
[ -x "$sshd_bin" ] || { echo "sshd not installed" >&2; exit 2; }
[ "$(id -u)" = "0" ] || { echo "start-sshd.sh must run as root (sshd password auth)" >&2; exit 2; }
mkdir -p "$work" /run/sshd
chmod 0755 "$work"
install -m 0755 "$here/fake-junos.sh" "$work/fake-junos.sh"
if ! id -u "$user" >/dev/null 2>&1; then useradd --create-home --shell /bin/bash "$user"; fi
echo "$user:$pass" | chpasswd
if [ -n "$rotate" ] || [ ! -f "$work/host_ed25519" ]; then
    rm -f "$work/host_ed25519" "$work/host_ed25519.pub"
    ssh-keygen -q -t ed25519 -N '' -f "$work/host_ed25519"
fi
cat > "$work/sshd_config" <<CFG
ListenAddress $addr
Port $port
HostKey $work/host_ed25519
PidFile $work/sshd.pid
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
PermitRootLogin no
AllowUsers $user
ForceCommand $work/fake-junos.sh
PrintMotd no
PrintLastLog no
LogLevel VERBOSE
CFG
if [ -f "$work/sshd.pid" ]; then kill "$(cat "$work/sshd.pid")" 2>/dev/null || true; sleep 0.3; fi
"$sshd_bin" -f "$work/sshd_config" -E "$work/sshd.log"
for i in $(seq 1 50); do [ -s "$work/sshd.pid" ] && break; sleep 0.1; done
cat "$work/sshd.pid"
