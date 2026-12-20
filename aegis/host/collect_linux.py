#!/usr/bin/env python3
"""AEGIS host collector - Linux. READ-ONLY, standard library only, sends nothing anywhere.

    python3 collect_linux.py > host.json          (run with sudo for the complete picture)

Items that need root and were not run as root are listed under "not_assessed" - never guessed.
"""
from __future__ import annotations

import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time


def sh(cmd: list[str], timeout: int = 20) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)  # nosec B603 - fixed argv, read-only commands
        return p.stdout if p.returncode == 0 or p.stdout else None
    except Exception:
        return None


def read(path: str, limit: int = 200_000) -> str | None:
    try:
        with open(path, errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def collect() -> dict:
    root = os.geteuid() == 0
    na: list[dict] = []
    d: dict = {"meta": {"collector": "aegis-linux", "version": 2, "collected": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                        "hostname": socket.gethostname(), "is_root": root, "python": platform.python_version()}}
    osr = {}
    for line in (read("/etc/os-release") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip().strip('"')
    d["os"] = {"id": osr.get("ID"), "version_id": osr.get("VERSION_ID"), "pretty": osr.get("PRETTY_NAME"), "kernel": platform.release(),
               "id_like": osr.get("ID_LIKE", "")}

    # --- SSH daemon -------------------------------------------------------------------------------------------------
    ssh: dict = {"installed": bool(shutil.which("sshd") or os.path.exists("/etc/ssh/sshd_config")), "effective": {}, "source": None}
    if ssh["installed"]:
        out = sh(["sshd", "-T"]) if root else None
        if out:
            ssh["source"] = "sshd -T"
            for line in out.splitlines():
                k, _, v = line.partition(" ")
                ssh["effective"][k.lower()] = v.strip()
        else:
            ssh["source"] = "config files (defaults assumed for unset keys)"
            files = ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))
            cfg: dict = {}
            for fn in (files[1:] + files[:1]):               # drop-ins are included first in the main file on modern distros
                in_match = False
                for line in (read(fn) or "").splitlines():
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    if line.lower().startswith("match "):
                        in_match = True
                    if in_match:
                        continue
                    k, _, v = line.partition(" ")
                    cfg.setdefault(k.lower(), v.strip())      # first occurrence wins in sshd
            ssh["effective"] = cfg
    d["ssh"] = ssh

    # --- firewall -------------------------------------------------------------------------------------------------
    fw: dict = {}
    fw["ufw_enabled"] = None
    ufw = read("/etc/ufw/ufw.conf")
    if ufw is not None:
        fw["ufw_enabled"] = bool(re.search(r"^ENABLED=yes", ufw, re.M))
    for svc in ("firewalld", "nftables", "iptables"):
        o = sh(["systemctl", "is-active", svc])
        fw[f"{svc}_active"] = (o or "").strip() == "active"
    if root:
        nft = sh(["nft", "list", "ruleset"])
        fw["nft_rules"] = len(nft.splitlines()) if nft else 0
        ipt = sh(["iptables", "-S"])
        fw["iptables_rules"] = max(0, len(ipt.splitlines()) - 3) if ipt else 0
        fw["iptables_input_policy"] = next((l.split()[-1] for l in (ipt or "").splitlines() if l.startswith("-P INPUT")), None)
    else:
        na.append({"check": "Firewall rule inspection (nft/iptables)", "reason": "needs root"})
    d["firewall"] = fw

    # --- listening sockets + live connections -----------------------------------------------------------------------------
    def proc_path(line: str):
        m = re.search(r"pid=(\d+)", line)
        if not m:
            return None
        try:
            return os.readlink(f"/proc/{m.group(1)}/exe")
        except OSError:
            return None

    listening = []
    for line in (sh(["ss", "-H", "-tulnp"]) or "").splitlines():
        parts = line.split()
        if len(parts) >= 5:
            addr, _, port = parts[4].rpartition(":")
            m = re.search(r'users:\(\("([^"]+)"', line)
            listening.append({"proto": parts[0], "address": addr.strip("[]"), "port": int(port) if port.isdigit() else None,
                              "process": m.group(1) if m else None, "path": proc_path(line)})
    d["listening"] = listening
    conns = []
    for line in (sh(["ss", "-H", "-tnp", "state", "established"]) or "").splitlines()[:600]:
        parts = line.split()
        if len(parts) >= 4:
            la, _, lp = parts[2].rpartition(":")
            ra, _, rp = parts[3].rpartition(":")
            if ra.strip("[]") in ("127.0.0.1", "::1"):
                continue
            m = re.search(r'users:\(\("([^"]+)"', line)
            conns.append({"local_address": la.strip("[]"), "local_port": int(lp) if lp.isdigit() else None, "remote_address": ra.strip("[]"),
                          "remote_port": int(rp) if rp.isdigit() else None, "process": m.group(1) if m else None, "path": proc_path(line)})
    d["connections"] = conns
    if not root:
        na.append({"check": "Program names for all listening ports and connections", "reason": "needs root"})

    # --- accounts ------------------------------------------------------------------------------------------------------
    users, uid0 = [], []
    for line in (read("/etc/passwd") or "").splitlines():
        f = line.split(":")
        if len(f) >= 7:
            users.append({"name": f[0], "uid": int(f[2]) if f[2].isdigit() else -1, "shell": f[6]})
            if f[2] == "0":
                uid0.append(f[0])
    d["users"] = {"uid0": uid0, "login_users": [u["name"] for u in users if u["uid"] >= 1000 and not u["shell"].endswith(("nologin", "false"))]}
    shadow = read("/etc/shadow") if root else None
    if shadow is not None:
        d["users"]["empty_password"] = [l.split(":")[0] for l in shadow.splitlines() if len(l.split(":")) > 1 and l.split(":")[1] == ""]
    else:
        na.append({"check": "Empty / weak password hashes", "reason": "needs root"})
    sudo_nopw = []
    for fn in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
        txt = read(fn)
        if txt is None:
            continue
        for l in txt.splitlines():
            if "NOPASSWD" in l and not l.strip().startswith("#"):
                sudo_nopw.append(l.strip()[:120])
    d["sudo_nopasswd"] = sudo_nopw if root else None
    if not root:
        na.append({"check": "sudoers NOPASSWD rules", "reason": "needs root"})

    # --- kernel hardening -----------------------------------------------------------------------------------------------
    keys = ["kernel/randomize_va_space", "net/ipv4/ip_forward", "net/ipv4/conf/all/accept_redirects", "net/ipv4/conf/all/send_redirects", "net/ipv4/conf/all/rp_filter",
            "net/ipv4/tcp_syncookies", "kernel/dmesg_restrict", "kernel/kptr_restrict", "fs/protected_hardlinks", "fs/protected_symlinks", "kernel/yama/ptrace_scope", "fs/suid_dumpable"]
    d["sysctl"] = {k: (read(f"/proc/sys/{k}") or "").strip() or None for k in keys}

    # --- updates -----------------------------------------------------------------------------------------------------------
    up: dict = {"manager": None}
    if shutil.which("apt"):
        up["manager"] = "apt"
        o = sh(["apt", "list", "--upgradable"], 60) or ""
        lines = [l for l in o.splitlines() if "/" in l and "upgradable" in l]
        up["pending"] = len(lines)
        up["pending_security"] = len([l for l in lines if "-security" in l])
        up["auto_updates"] = bool(shutil.which("unattended-upgrades")) and 'Unattended-Upgrade "1"' in (read("/etc/apt/apt.conf.d/20auto-upgrades") or "")
    elif shutil.which("dnf") or shutil.which("yum"):
        up["manager"] = "dnf"
        o = sh(["dnf", "-q", "check-update", "--security"], 90)
        up["pending_security"] = len([l for l in (o or "").splitlines() if re.match(r"^\S+\.\S+\s+\S+\s+\S+", l)]) if o is not None else None
        up["auto_updates"] = (sh(["systemctl", "is-enabled", "dnf-automatic.timer"]) or "").strip() == "enabled"
    up["reboot_required"] = os.path.exists("/var/run/reboot-required")
    d["updates"] = up

    # --- encryption / MAC / protection -----------------------------------------------------------------------------------------
    lsblk = sh(["lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"])
    enc = None
    if lsblk:
        try:
            enc = "crypt" in lsblk or "crypto_LUKS" in lsblk
        except Exception:
            enc = None
    d["disk_encryption"] = enc
    d["apparmor"] = (read("/sys/module/apparmor/parameters/enabled") or "").strip() == "Y"
    se = read("/sys/fs/selinux/enforce")
    d["selinux"] = {"present": se is not None, "enforcing": (se or "").strip() == "1"}
    d["intrusion_prevention"] = {s: (sh(["systemctl", "is-active", s]) or "").strip() == "active" for s in ("fail2ban", "crowdsec", "auditd")}
    d["time_sync"] = (sh(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]) or "").strip() or None

    # --- risky files -------------------------------------------------------------------------------------------------------------
    d["world_writable_etc"] = (sh(["find", "/etc", "-xdev", "-type", "f", "-perm", "-0002"], 30) or "").split()[:20]
    suid = (sh(["find", "/", "-xdev", "-perm", "-4000", "-type", "f"], 40) or "").split()
    d["suid_unusual"] = [p for p in suid if re.match(r"^/(tmp|var/tmp|home|dev/shm|run/user)/", p)]
    d["suid_count"] = len(suid)
    sock = "/var/run/docker.sock"
    d["docker_socket"] = {"exists": os.path.exists(sock), "mode": oct(os.stat(sock).st_mode & 0o777) if os.path.exists(sock) else None}
    d["cron_world_writable"] = [p for p in glob.glob("/etc/cron*/*") if os.path.isfile(p) and os.stat(p).st_mode & 0o002][:10]
    # --- installed packages (name/version only; used to look up known CVEs) ---------------------------------------------------
    pk = []
    if shutil.which("dpkg-query"):
        for line in (sh(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Status}\n"], 60) or "").splitlines():
            f = line.split("\t")
            if len(f) >= 5 and f[4].endswith("installed"):
                pk.append({"name": f[0], "version": f[1], "source": f[2] or f[0], "source_version": f[3] or f[1]})
    elif shutil.which("apk"):
        for line in (sh(["apk", "info", "-v"], 30) or "").splitlines():
            m = re.match(r"^(.+?)-(\d[^-]*-r\d+)$", line.strip())
            if m:
                pk.append({"name": m.group(1), "version": m.group(2)})
    d["packages"] = pk[:6000]
    d["not_assessed"] = na
    return d


if __name__ == "__main__":
    json.dump(collect(), sys.stdout)
