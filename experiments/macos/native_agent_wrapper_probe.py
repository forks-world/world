#!/usr/bin/env python3
"""Native macOS Agent wrapper -> non-SIP toolchain -> Silo combination probe.

Validates the native macOS composition described in docs/macos-backend-reassessment.md:
  1. World's Mach-O Hardened Runtime preflight rejects uninjectable binaries
     (e.g. Claude Code) before spawn while allowing injectable ones (OpenCode,
     Node, Fish).
  2. Uninjected Claude Code invoking CLAUDE_CODE_SHELL_PREFIX reaches a World
     wrapper that re-establishes Silo (DYLD_INSERT_LIBRARIES + private /tmp +
     ACK) for a non-SIP target (fish / node / optional non-SIP POSIX shell):
       - ACK confirms libworld_silo_bind.dylib loaded across the Claude boundary.
       - /tmp writes land inside the workspace private temp root, not host /tmp.
       - Spawning SIP /bin/sh from the Silo-injected hook fails with EACCES.
       - Spawning a non-SIP child inherits Silo.
       - Connecting/binding localhost without an active alias fails (no host fallback).
  3. Optional same-port two-workspace isolation when --alias-a and --alias-b are
     already configured on lo0 (skipped honestly when aliases are absent).

Does not modify user settings, install software, disable SIP, or call any model.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]

WRAPPER_C = r'''
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void set_or_die(const char *k, const char *v) {
    if (!v || !*v || setenv(k, v, 1) != 0) _exit(125);
}

int main(int argc, char **argv) {
    const char *log_path = getenv("WORLD_WRAPPER_LOG");
    const char *dylib = getenv("WORLD_WRAPPER_DYLIB");
    const char *silo_ip = getenv("WORLD_WRAPPER_SILO_IP");
    const char *ack = getenv("WORLD_WRAPPER_ACK");
    const char *wtmp = getenv("WORLD_WRAPPER_TMP");
    const char *tmpdir = getenv("WORLD_WRAPPER_TMPDIR");
    const char *world_id = getenv("WORLD_WRAPPER_WORLD_ID");
    const char *runner = getenv("WORLD_WRAPPER_RUNNER");
    const char *runner_flag = getenv("WORLD_WRAPPER_RUNNER_FLAG");

    if (log_path && *log_path) {
        FILE *f = fopen(log_path, "a");
        if (f) {
            fprintf(f, "argc=%d\n", argc);
            if (argc >= 2) fprintf(f, "cmd=%s\n", argv[1]);
            fclose(f);
        }
    }
    if (argc != 2 || !runner || !*runner) return 125;

    set_or_die("DYLD_INSERT_LIBRARIES", dylib);
    set_or_die("SILO_IP", silo_ip);
    set_or_die("SILO_CONNECT", "1");
    set_or_die("WORLD_SILO_ACTIVE", "1");
    set_or_die("WORLD_SILO_ACK", ack);
    set_or_die("WORLD_TMP", wtmp);
    set_or_die("TMPDIR", tmpdir);
    set_or_die("WORLD_ID", world_id);

    if (runner_flag && *runner_flag) {
        execl(runner, runner, runner_flag, argv[1], (char *)0);
    } else {
        execl(runner, runner, argv[1], (char *)0);
    }
    fprintf(stderr, "wrapper exec %s failed: %s\n", runner, strerror(errno));
    return 125;
}
'''

NODE_VERIFY_SCRIPT = r'''
const fs = require("fs");
const net = require("net");
const cp = require("child_process");

const outFile = process.env.WORLD_PROBE_OUT;
const markerName = process.env.WORLD_PROBE_TMP_MARKER;
const hostServerPort = process.env.WORLD_PROBE_HOST_PORT ? Number(process.env.WORLD_PROBE_HOST_PORT) : 0;

const report = {
  pid: process.pid,
  world_id: process.env.WORLD_ID || null,
  silo_ip: process.env.SILO_IP || null,
  tmp_write_ok: false,
  sip_sh_error: null,
  child_node_ok: false,
  host_fallback_blocked: null,
};

// 1. Write to /tmp/<markerName> (must land inside WORLD_TMP/tmp, not host /tmp).
fs.writeFileSync("/tmp/" + markerName, "SILO_TMP_OK:" + (process.env.WORLD_ID || ""));
report.tmp_write_ok = fs.readFileSync("/tmp/" + markerName, "utf8").startsWith("SILO_TMP_OK:");

// 2. Spawning SIP /bin/sh must be refused (EACCES).
const sip = cp.spawnSync("/bin/sh", ["-c", "echo ESCAPED"], { encoding: "utf8" });
report.sip_sh_error = sip.error ? sip.error.code : ("exit:" + sip.status);

// 3. Spawning non-SIP child (node) must inherit Silo and see the same private /tmp.
const child = cp.spawnSync(
  process.execPath,
  ["-e", `const fs=require('fs'); process.stdout.write(fs.readFileSync('/tmp/${markerName}','utf8'));`],
  { encoding: "utf8" }
);
report.child_node_ok = child.status === 0 && child.stdout.startsWith("SILO_TMP_OK:");

function finish() {
  fs.writeFileSync(outFile, JSON.stringify(report, null, 2));
  process.exit(0);
}

// 4. If a host-only server is listening on 127.0.0.1:<hostServerPort>, connecting
//    from this Silo-injected process must fail (no fallback to host localhost).
if (hostServerPort > 0) {
  const sock = net.createConnection({ host: "127.0.0.1", port: hostServerPort });
  let done = false;
  sock.setTimeout(1500);
  sock.on("connect", () => {
    if (!done) {
      done = true;
      report.host_fallback_blocked = false;
      sock.destroy();
      finish();
    }
  });
  sock.on("error", (err) => {
    if (!done) {
      done = true;
      report.host_fallback_blocked = true;
      report.host_connect_error = err.code || err.message;
      finish();
    }
  });
  sock.on("timeout", () => {
    if (!done) {
      done = true;
      report.host_fallback_blocked = true;
      report.host_connect_error = "TIMEOUT";
      sock.destroy();
      finish();
    }
  });
} else {
  finish();
}
'''


def alias_bindable(ip: str) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def make_private_temp(root: Path, ip: str) -> Path:
    base = root / "home" / ".world" / "tmp" / ip
    (root / "home" / ".world").mkdir(parents=True, exist_ok=True)
    os.chmod(root / "home" / ".world", 0o700)
    (root / "home" / ".world" / "tmp").mkdir(parents=True, exist_ok=True)
    os.chmod(root / "home" / ".world" / "tmp", 0o700)
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    (base / "tmp").mkdir(exist_ok=True)
    os.chmod(base / "tmp", 0o1777)
    (base / "var" / "tmp").mkdir(parents=True, exist_ok=True)
    os.chmod(base / "var", 0o700)
    os.chmod(base / "var" / "tmp", 0o1777)
    return base.resolve()


def run_preflight(preflight_bin: Path, paths: list[str]) -> list[dict]:
    existing = [str(Path(p).resolve()) for p in paths if p and Path(p).exists()]
    if not existing:
        return []
    proc = subprocess.run(
        [str(preflight_bin), *existing],
        capture_output=True,
        text=True,
        timeout=30,
    )
    rows = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def run_claude_hook(
    claude: str,
    root: Path,
    case_name: str,
    wrapper: Path,
    dylib: Path,
    silo_ip: str,
    runner: str,
    runner_flag: str,
    hook_cmd: str,
    extra_env: dict[str, str],
) -> dict:
    case_dir = root / case_name
    for sub in ("home", "config", "project"):
        (case_dir / sub).mkdir(parents=True, exist_ok=True)
    wtmp = make_private_temp(case_dir, silo_ip)
    ack = case_dir / "silo.ack"
    ack.write_text("")
    wlog = case_dir / "wrapper.log"
    settings = {
        "hooks": {
            "SessionStart": [
                {
                    "matcher": "startup",
                    "hooks": [{"type": "command", "command": hook_cmd}],
                }
            ]
        }
    }
    settings_path = case_dir / "settings.json"
    settings_path.write_text(json.dumps(settings))

    env = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(case_dir / "home"),
        "TMPDIR": str(case_dir),
        "CLAUDE_CONFIG_DIR": str(case_dir / "config"),
        "TERM": "dumb",
        "CLAUDE_CODE_SHELL_PREFIX": str(wrapper),
        "DISABLE_AUTOUPDATER": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "WORLD_WRAPPER_LOG": str(wlog),
        "WORLD_WRAPPER_DYLIB": str(dylib),
        "WORLD_WRAPPER_SILO_IP": silo_ip,
        "WORLD_WRAPPER_ACK": str(ack),
        "WORLD_WRAPPER_TMP": str(wtmp),
        "WORLD_WRAPPER_TMPDIR": str(wtmp / "tmp") + "/",
        "WORLD_WRAPPER_WORLD_ID": case_name,
        "WORLD_WRAPPER_RUNNER": runner,
        "WORLD_WRAPPER_RUNNER_FLAG": runner_flag,
        **extra_env,
    }
    proc = subprocess.Popen(
        [
            claude,
            "--init-only",
            "--setting-sources",
            "",
            "--settings",
            str(settings_path),
            "--no-session-persistence",
        ],
        cwd=case_dir / "project",
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()

    return {
        "case": case_name,
        "runner": runner,
        "silo_ip": silo_ip,
        "exit": proc.returncode,
        "timeout": timed_out,
        "wrapper_called": wlog.exists(),
        "wrapper_log": wlog.read_text() if wlog.exists() else "",
        "ack": ack.read_text().strip() if ack.exists() else "",
        "private_tmp": str(wtmp),
        "stdout": out,
        "stderr": err,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--claude", default=shutil.which("claude"))
    parser.add_argument("--opencode", default=shutil.which("opencode"))
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--fish", default=shutil.which("fish"))
    parser.add_argument(
        "--shell",
        default=None,
        help="Optional non-SIP POSIX shell (e.g. /opt/homebrew/bin/bash or dash)",
    )
    parser.add_argument("--alias-a", default=None, help="Pre-configured lo0 alias for World A")
    parser.add_argument("--alias-b", default=None, help="Pre-configured lo0 alias for World B")
    args = parser.parse_args()

    if sys.platform != "darwin":
        parser.error("requires macOS")
    if not args.claude or not args.node:
        parser.error("requires claude and non-SIP node on PATH (or --claude/--node)")
    if args.shell is not None and (not args.shell or not Path(args.shell).is_file()):
        parser.error(f"--shell must be an existing executable file: {args.shell!r}")

    dylib = (ROOT / "target/debug/libworld_silo_bind.dylib").resolve()
    preflight_bin = (ROOT / "target/debug/examples/macos_preflight_check").resolve()
    if not dylib.exists() or not preflight_bin.exists():
        parser.error(
            "build first with: cargo build --workspace --locked && "
            "cargo build -p world-runtime --example macos_preflight_check --locked"
        )

    # Keep probe directory outside /tmp and /var/folders so WORLD_TMP validation accepts it.
    scratch_base = ROOT / "target" / "test-work"
    scratch_base.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="world-native-wrapper-", dir=scratch_base)).resolve()
    print(f"Evidence: {root}", flush=True)

    wrapper_src = root / "wrapper.c"
    wrapper_bin = root / "wrapper"
    wrapper_src.write_text(WRAPPER_C)
    subprocess.run(
        ["/usr/bin/clang", str(wrapper_src), "-o", str(wrapper_bin)],
        check=True,
        timeout=30,
    )

    claude = str(Path(args.claude).resolve())
    node = str(Path(args.node).resolve())
    fish = str(Path(args.fish).resolve()) if args.fish and Path(args.fish).exists() else None
    posix_shell = str(Path(args.shell).resolve()) if args.shell else None
    opencode = (
        str(Path(args.opencode).resolve())
        if args.opencode and Path(args.opencode).exists()
        else None
    )

    evidence: dict = {
        "host": {
            "platform": platform.platform(),
            "mac_ver": platform.mac_ver()[0],
            "machine": platform.machine(),
        },
        "preflight": [],
        "claude_wrapper_node": None,
        "claude_wrapper_fish": None,
        "claude_wrapper_posix_shell": None,
        "opencode_direct_injection": None,
        "same_port_service_isolation": None,
    }

    # 1. Real Mach-O preflight checks
    evidence["preflight"] = run_preflight(
        preflight_bin,
        [p for p in (claude, opencode, node, fish, posix_shell) if p],
    )
    by_path = {row["path"]: row for row in evidence["preflight"]}
    claude_preflight_rejected = (
        claude in by_path
        and by_path[claude]["injectable"] is False
        and "Hardened Runtime" in by_path[claude].get("error", "")
    )
    node_preflight_allowed = node in by_path and by_path[node]["injectable"] is True
    opencode_preflight_allowed = (
        True if not opencode else (opencode in by_path and by_path[opencode]["injectable"] is True)
    )
    SIP_PREFIXES = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/System/")
    shell_is_sip = bool(posix_shell and any(posix_shell.startswith(p) for p in SIP_PREFIXES))
    shell_preflight_allowed = (
        True
        if not posix_shell
        else (
            not shell_is_sip
            and posix_shell in by_path
            and by_path[posix_shell]["injectable"] is True
        )
    )

    # 2. Host-only TCP listener to verify Silo-injected hook cannot fall back to host localhost
    host_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    host_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    host_srv.bind(("127.0.0.1", 0))
    host_srv.listen(4)
    host_port = host_srv.getsockname()[1]

    try:
        # 2a. Claude -> CLAUDE_CODE_SHELL_PREFIX -> wrapper -> Silo -> non-SIP Node
        marker_name = f"world-wrapper-probe-{os.getpid()}.txt"
        host_tmp_marker = Path("/tmp") / marker_name
        if host_tmp_marker.exists():
            host_tmp_marker.unlink()

        node_script = root / "verify.js"
        node_script.write_text(NODE_VERIFY_SCRIPT)
        node_out = root / "node-result.json"
        res_node = run_claude_hook(
            claude=claude,
            root=root,
            case_name="claude-node",
            wrapper=wrapper_bin,
            dylib=dylib,
            silo_ip="127.77.254.201",
            runner=node,
            runner_flag="-e",
            hook_cmd=f"require({json.dumps(str(node_script))})",
            extra_env={
                "WORLD_PROBE_OUT": str(node_out),
                "WORLD_PROBE_TMP_MARKER": marker_name,
                "WORLD_PROBE_HOST_PORT": str(host_port),
            },
        )
        res_node["script_report"] = json.loads(node_out.read_text()) if node_out.exists() else None
        res_node["private_tmp_marker_exists"] = (
            Path(res_node["private_tmp"]) / "tmp" / marker_name
        ).exists()
        res_node["host_tmp_marker_exists"] = host_tmp_marker.exists()
        if host_tmp_marker.exists():
            host_tmp_marker.unlink()
        evidence["claude_wrapper_node"] = res_node

        # 2b. Claude -> CLAUDE_CODE_SHELL_PREFIX -> wrapper -> Silo -> non-SIP Fish shell (if present)
        if fish:
            fish_marker = f"world-wrapper-fish-{os.getpid()}.txt"
            host_fish_marker = Path("/tmp") / fish_marker
            if host_fish_marker.exists():
                host_fish_marker.unlink()
            fish_sip_out = root / "fish-sip.txt"
            fish_cmd = (
                f"printf FISH_SILO_OK > /tmp/{fish_marker}; "
                f"/bin/sh -c 'echo ESCAPED' >/dev/null 2>&1; "
                f"printf '%s' $status > {shlex.quote(str(fish_sip_out))}"
            )
            res_fish = run_claude_hook(
                claude=claude,
                root=root,
                case_name="claude-fish",
                wrapper=wrapper_bin,
                dylib=dylib,
                silo_ip="127.77.254.202",
                runner=fish,
                runner_flag="-c",
                hook_cmd=fish_cmd,
                extra_env={},
            )
            res_fish["private_tmp_marker"] = (
                (Path(res_fish["private_tmp"]) / "tmp" / fish_marker).read_text()
                if (Path(res_fish["private_tmp"]) / "tmp" / fish_marker).exists()
                else None
            )
            res_fish["host_tmp_marker_exists"] = host_fish_marker.exists()
            if host_fish_marker.exists():
                host_fish_marker.unlink()
            res_fish["sip_sh_status"] = (
                fish_sip_out.read_text().strip() if fish_sip_out.exists() else None
            )
            evidence["claude_wrapper_fish"] = res_fish

        # 2c. Optional non-SIP POSIX shell if supplied via --shell
        if posix_shell and shell_is_sip:
            evidence["claude_wrapper_posix_shell"] = {
                "runner": posix_shell,
                "rejected": "sip_protected_shell",
            }
        elif posix_shell:
            sh_marker = f"world-wrapper-sh-{os.getpid()}.txt"
            host_sh_marker = Path("/tmp") / sh_marker
            if host_sh_marker.exists():
                host_sh_marker.unlink()
            sh_sip_out = root / "sh-sip.txt"
            sh_cmd = (
                f"printf POSIX_SILO_OK > /tmp/{sh_marker}; "
                f"/bin/sh -c 'echo ESCAPED' >/dev/null 2>&1; "
                f"printf '%s' \"$?\" > {shlex.quote(str(sh_sip_out))}"
            )
            res_sh = run_claude_hook(
                claude=claude,
                root=root,
                case_name="claude-posix-shell",
                wrapper=wrapper_bin,
                dylib=dylib,
                silo_ip="127.77.254.203",
                runner=posix_shell,
                runner_flag="-c",
                hook_cmd=sh_cmd,
                extra_env={},
            )
            res_sh["private_tmp_marker"] = (
                (Path(res_sh["private_tmp"]) / "tmp" / sh_marker).read_text()
                if (Path(res_sh["private_tmp"]) / "tmp" / sh_marker).exists()
                else None
            )
            res_sh["host_tmp_marker_exists"] = host_sh_marker.exists()
            if host_sh_marker.exists():
                host_sh_marker.unlink()
            res_sh["sip_sh_status"] = (
                sh_sip_out.read_text().strip() if sh_sip_out.exists() else None
            )
            evidence["claude_wrapper_posix_shell"] = res_sh
    finally:
        host_srv.close()

    # 3. Direct OpenCode Silo injection check (no model call)
    if opencode:
        oc_dir = root / "opencode-direct"
        oc_dir.mkdir()
        oc_tmp = make_private_temp(oc_dir, "127.77.254.204")
        oc_ack = oc_dir / "silo.ack"
        oc_ack.write_text("")
        oc_env = {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(oc_dir / "home"),
            "DYLD_INSERT_LIBRARIES": str(dylib),
            "SILO_IP": "127.77.254.204",
            "SILO_CONNECT": "1",
            "WORLD_SILO_ACTIVE": "1",
            "WORLD_SILO_ACK": str(oc_ack),
            "WORLD_TMP": str(oc_tmp),
            "TMPDIR": str(oc_tmp / "tmp") + "/",
            "WORLD_ID": "opencode-direct",
        }
        oc_proc = subprocess.run(
            [opencode, "--version"],
            env=oc_env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        evidence["opencode_direct_injection"] = {
            "exit": oc_proc.returncode,
            "version": oc_proc.stdout.strip(),
            "ack": oc_ack.read_text().strip(),
        }

    # 4. Optional two-workspace same-port service test when lo0 aliases are ready
    if args.alias_a and args.alias_b and alias_bindable(args.alias_a) and alias_bindable(args.alias_b):
        # Pick a free port on both aliases
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind((args.alias_a, 0))
        port = probe_sock.getsockname()[1]
        probe_sock.close()

        servers = []
        try:
            for label, ip in (("A", args.alias_a), ("B", args.alias_b)):
                sdir = root / f"srv-{label}"
                sdir.mkdir()
                stmp = make_private_temp(sdir, ip)
                sack = sdir / "silo.ack"
                sack.write_text("")
                srv_env = {
                    "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
                    "HOME": str(sdir / "home"),
                    "DYLD_INSERT_LIBRARIES": str(dylib),
                    "SILO_IP": ip,
                    "SILO_CONNECT": "1",
                    "WORLD_SILO_ACTIVE": "1",
                    "WORLD_SILO_ACK": str(sack),
                    "WORLD_TMP": str(stmp),
                    "TMPDIR": str(stmp / "tmp") + "/",
                    "WORLD_ID": f"world-{label}",
                }
                code = (
                    f"const http=require('http');"
                    f"const s=http.createServer((q,r)=>{{r.end('WORLD_{label}');}});"
                    f"s.listen({port},'127.0.0.1',()=>console.log('READY'));"
                )
                p = subprocess.Popen(
                    [node, "-e", code],
                    env=srv_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                servers.append(p)
                line = p.stdout.readline().strip()
                if line != "READY":
                    raise RuntimeError(f"server {label} failed to start: {p.stderr.read()}")

            replies = {}
            for label, ip in (("A", args.alias_a), ("B", args.alias_b)):
                out_file = root / f"reply-{label}.txt"
                fetch_js = (
                    f"require('http').get('http://127.0.0.1:{port}/',r=>{{"
                    f"let b='';r.on('data',c=>b+=c);"
                    f"r.on('end',()=>require('fs').writeFileSync({json.dumps(str(out_file))},b));"
                    f"}}).on('error',e=>{{console.error(e);process.exit(1);}});"
                )
                r = run_claude_hook(
                    claude=claude,
                    root=root,
                    case_name=f"same-port-{label}",
                    wrapper=wrapper_bin,
                    dylib=dylib,
                    silo_ip=ip,
                    runner=node,
                    runner_flag="-e",
                    hook_cmd=fetch_js,
                    extra_env={},
                )
                replies[label] = {
                    "ack": r["ack"],
                    "reply": out_file.read_text() if out_file.exists() else None,
                }
            evidence["same_port_service_isolation"] = {
                "status": "executed",
                "port": port,
                "replies": replies,
            }
        finally:
            for p in servers:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
    else:
        evidence["same_port_service_isolation"] = {
            "status": "skipped_no_aliases",
            "note": "pass --alias-a and --alias-b with configured lo0 aliases to run same-port service test",
        }

    (root / "results.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False))
    print(json.dumps(evidence, indent=2, ensure_ascii=False), flush=True)

    nr = evidence["claude_wrapper_node"]
    sr = nr["script_report"] or {}
    passed = (
        claude_preflight_rejected
        and node_preflight_allowed
        and opencode_preflight_allowed
        and shell_preflight_allowed
        and nr["wrapper_called"]
        and not nr["timeout"]
        and nr["ack"] == "world-silo-v1"
        and nr["private_tmp_marker_exists"] is True
        and nr["host_tmp_marker_exists"] is False
        and sr.get("tmp_write_ok") is True
        and sr.get("sip_sh_error") == "EACCES"
        and sr.get("child_node_ok") is True
        and sr.get("host_fallback_blocked") is True
    )
    if fish:
        fr = evidence["claude_wrapper_fish"]
        passed = passed and (
            fr["wrapper_called"]
            and not fr["timeout"]
            and fr["ack"] == "world-silo-v1"
            and fr["private_tmp_marker"] == "FISH_SILO_OK"
            and fr["host_tmp_marker_exists"] is False
            and fr["sip_sh_status"] not in (None, "0")
        )
    if posix_shell:
        sr_sh = evidence["claude_wrapper_posix_shell"]
        passed = passed and (
            sr_sh is not None
            and sr_sh.get("wrapper_called")
            and not sr_sh.get("timeout")
            and sr_sh.get("exit") == 0
            and sr_sh.get("ack") == "world-silo-v1"
            and sr_sh.get("private_tmp_marker") == "POSIX_SILO_OK"
            and sr_sh.get("host_tmp_marker_exists") is False
            and sr_sh.get("sip_sh_status") not in (None, "0")
        )
    if opencode:
        oc = evidence["opencode_direct_injection"]
        passed = passed and (oc["exit"] == 0 and oc["ack"] == "world-silo-v1")
    sp = evidence["same_port_service_isolation"]
    if sp["status"] == "executed":
        passed = passed and (
            sp["replies"]["A"]["reply"] == "WORLD_A"
            and sp["replies"]["B"]["reply"] == "WORLD_B"
        )
    print("PASS" if passed else "FAIL", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
