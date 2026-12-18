#!/usr/bin/env bash
# Standalone Linux CLI Endpoint Security Telemetry Probe
# Uses: ps, ss, lsof, journalctl / auth.log, who, sha256sum, iptables/ufw

set -euo pipefail

echo "============================================================"
echo " NetWatch-CESM :: Linux CLI Security Telemetry Snapshot"
echo " Hostname : $(hostname)"
echo " Kernel   : $(uname -srm)"
echo " Time UTC : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "============================================================"

echo -e "\n[1/7] Active Logged-In Users (who)"
who || true

echo -e "\n[2/7] Top Processes by CPU (ps)"
ps -eo pid,ppid,user:16,pcpu,pmem,comm,args --sort=-pcpu | head -n 16 || true

echo -e "\n[3/7] Active Network Sockets & Listening Ports (ss -tunap)"
if command -v ss >/dev/null 2>&1; then
    ss -tunap | head -n 25 || true
elif command -v netstat >/dev/null 2>&1; then
    netstat -tunap | head -n 25 || true
fi

echo -e "\n[4/7] Deleted Binaries Still Running in Memory (lsof +L1)"
if command -v lsof >/dev/null 2>&1; then
    lsof +L1 2>/dev/null | head -n 15 || echo "None detected or insufficient privileges"
else
    echo "lsof not installed"
fi

echo -e "\n[5/7] Recent SSH / Auth Failures (journalctl / auth.log)"
if command -v journalctl >/dev/null 2>&1; then
    journalctl -u ssh -u sshd -n 25 --no-pager 2>/dev/null | grep -iE "failed|invalid|accepted" || echo "No recent sshd matches"
elif [ -r /var/log/auth.log ]; then
    grep -iE "failed|invalid|accepted" /var/log/auth.log | tail -n 20 || true
else
    echo "No readable auth log"
fi

echo -e "\n[6/7] Critical Identity & Persistence File Hashes (sha256sum)"
for target in /etc/passwd /etc/group /etc/crontab /etc/ssh/sshd_config /etc/sudoers; do
    if [ -r "$target" ]; then
        sha256sum "$target"
    fi
done

echo -e "\n[7/7] Host Firewall Status (ufw / iptables)"
if command -v ufw >/dev/null 2>&1; then
    ufw status 2>/dev/null || echo "ufw requires root"
elif command -v iptables >/dev/null 2>&1; then
    iptables -L -n 2>/dev/null | head -n 25 || echo "iptables requires root/CAP_NET_ADMIN"
fi
