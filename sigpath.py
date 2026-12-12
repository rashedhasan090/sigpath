#!/usr/bin/env python3
"""sigpath: replay what actually becomes PID 1 in a Dockerfile and whether SIGTERM can reach it."""
import argparse, json, os, re, shlex, sys

__version__ = "0.1.0"
SEV = {"info": 0, "warn": 1, "error": 2}
SIGNALS = {"SIGTERM","SIGINT","SIGQUIT","SIGHUP","SIGKILL","SIGUSR1","SIGUSR2","SIGSTOP","SIGWINCH","SIGCONT"}
INITS = {"tini", "dumb-init", "s6-svscan", "catatonit", "tini-static", "docker-init"}
NO_FWD = {"npm": "npm", "yarn": "yarn", "npx": "npx", "pnpm": "pnpm"}
INTERP = {"node", "python", "python3", "ruby", "php", "java"}


def logical_lines(text):
    out, buf, start = [], "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if s.startswith("#") and buf:
            continue
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        out.append((start, buf.strip()))
        buf = ""
    if buf:
        out.append((start, buf.strip()))
    return out


def parse_cmd(arg):
    """Return (argv, form). Docker treats invalid JSON as shell form."""
    a = arg.strip()
    if a.startswith("["):
        try:
            v = json.loads(a)
            if isinstance(v, list) and all(isinstance(x, str) for x in v):
                return v, "exec"
        except ValueError:
            return ["/bin/sh", "-c", a], "badjson"
    return ["/bin/sh", "-c", a], "shell"


def parse(text):
    stages = []
    for ln, line in logical_lines(text):
        m = re.match(r"(\w+)\s*(.*)$", line, re.S)
        if not m:
            continue
        ins, arg = m.group(1).upper(), m.group(2)
        if ins == "FROM":
            fm = re.match(r"(?:--\S+\s+)*(\S+)(?:\s+[aA][sS]\s+(\S+))?", arg)
            stages.append({"base": fm.group(1) if fm else arg, "name": fm.group(2) if fm else None,
                           "line": ln, "ep": [], "cmd": [], "copies": {}, "stopsignal": None, "shell": None, "user": None})
        elif stages:
            s = stages[-1]
            if ins == "ENTRYPOINT": s["ep"].append((ln, arg))
            elif ins == "CMD": s["cmd"].append((ln, arg))
            elif ins == "STOPSIGNAL": s["stopsignal"] = (ln, arg.strip())
            elif ins == "SHELL": s["shell"] = (ln, arg)
            elif ins in ("COPY", "ADD"):
                parts = [p for p in shlex.split(arg) if not p.startswith("--")] if arg.strip() and not arg.strip().startswith("[") else []
                if len(parts) >= 2:
                    dst = parts[-1]
                    for src in parts[:-1]:
                        base = dst + os.path.basename(src) if dst.endswith("/") else dst
                        s["copies"][base] = src
    return stages


def script_issue(path):
    try:
        lines = [l.rstrip() for l in open(path, errors="replace")]
    except OSError:
        return "unreadable", None
    body = [(i, l.strip()) for i, l in enumerate(lines, 1) if l.strip() and not l.strip().startswith("#")]
    if not body:
        return "empty", None
    shebang = lines[0] if lines and lines[0].startswith("#!") else ""
    execs = [i for i, l in body if re.match(r"exec\s", l)]
    last = body[-1]
    if not execs:
        return "noexec", last[0]
    if execs[-1] != last[0] and not re.search(r"\bfi\b|^\}$|^esac$", last[1]):
        return "execnotlast", execs[-1]
    return "ok", None


def analyze(path, stage=None):
    text = open(path, errors="replace").read()
    ctx = os.path.dirname(os.path.abspath(path))
    stages = parse(text)
    F = []
    def add(sev, code, line, msg):
        F.append({"severity": sev, "code": code, "line": line, "message": msg})
    if not stages:
        return {"file": path, "stage": None, "pid1": None, "argv": [], "findings": [
            {"severity": "error", "code": "NO_FROM", "line": 0, "message": "no FROM instruction found"}]}
    st = stages[-1]
    if stage:
        st = next((s for s in stages if s["name"] == stage), None)
        if st is None:
            raise SystemExit("sigpath: no stage named %r" % stage)
    for kind in ("ep", "cmd"):
        if len(st[kind]) > 1:
            add("info", "SHADOWED_" + kind.upper(), st[kind][0][0],
                "%d %s instructions; only the last (line %d) takes effect" % (len(st[kind]), kind.upper(), st[kind][-1][0]))
    ep = parse_cmd(st["ep"][-1][1]) if st["ep"] else None
    cmd = parse_cmd(st["cmd"][-1][1]) if st["cmd"] else None
    epl = st["ep"][-1][0] if st["ep"] else None
    cmdl = st["cmd"][-1][0] if st["cmd"] else None
    for (v, ln, k) in ((ep, epl, "ENTRYPOINT"), (cmd, cmdl, "CMD")):
        if v and v[1] == "badjson":
            add("warn", "BAD_JSON_EXEC", ln, "%s looks like exec form but is not valid JSON, so Docker silently runs it as shell form under /bin/sh -c" % k)
        if v and v[1] == "exec" and any(re.search(r"\$[A-Za-z_{(]", a) for a in v[0]) and not (v[0][:2] in (["sh", "-c"], ["/bin/sh", "-c"], ["bash", "-c"], ["/bin/bash", "-c"])):
            add("warn", "EXEC_NO_EXPAND", ln, "%s exec form contains $VAR but nothing expands it (no shell); the literal text is passed" % k)
    if st["shell"]:
        add("info", "SHELL_CHANGED", st["shell"][0], "SHELL instruction changes the wrapper used for shell-form commands: " + st["shell"][1])
    shell_argv = ["/bin/sh", "-c"]
    if st["shell"]:
        try:
            shell_argv = json.loads(st["shell"][1])
        except ValueError:
            pass
    def fix(v):
        if v and v[1] in ("shell", "badjson") and v[0][:2] == ["/bin/sh", "-c"]:
            return [shell_argv + [v[0][2]], v[1]]
        return v
    ep, cmd = fix(ep), fix(cmd)
    if ep and ep[1] != "exec" and cmd:
        add("warn", "CMD_IGNORED", cmdl, "ENTRYPOINT is shell form (line %d), so CMD is passed as extra args to sh -c and effectively ignored" % epl)
        argv = ep[0]
    elif ep:
        argv = ep[0] + (cmd[0] if cmd else [])
    elif cmd:
        argv = cmd[0]
    else:
        add("info", "NO_COMMAND", st["line"], "no ENTRYPOINT/CMD in this stage; PID 1 comes from the base image %s" % st["base"])
        argv = []
    decl = epl or cmdl
    form = (ep or cmd)[1] if (ep or cmd) else None
    pid1 = argv[0] if argv else None
    pb = os.path.basename(pid1) if pid1 else None
    wraps = bool(argv) and pb in ("sh", "bash", "dash", "ash", "zsh") and len(argv) >= 3 and argv[1] in ("-c", "-ec", "-ce", "-lc")
    if wraps:
        s = argv[2].strip()
        if re.match(r"exec\s", s):
            pass
        elif re.search(r"&&|\|\||;|\||&\s*$|\bwait\b", s):
            add("error", "SIGNAL_SWALLOWED", decl, "PID 1 is %s -c running a compound command (%s); SIGTERM hits the shell, which does not forward it, so 'docker stop' waits 10s then SIGKILLs. Prefix the last command with exec" % (pb, s[:60]))
        else:
            add("warn", "SHELL_WRAPPER", decl, "PID 1 is %s -c wrapping '%s'; some shells (busybox/dash) keep running as parent and do not forward signals. Use exec form or prefix exec" % (pb, s[:60]))
        m = re.match(r"(?:exec\s+)?(\S+)", s)
        eff = os.path.basename(m.group(1)) if m else pb
    else:
        eff = pb
    if pb in INITS or (len(argv) > 1 and os.path.basename(argv[1]) in INITS):
        pass
    elif pb in NO_FWD or (wraps and eff in NO_FWD):
        add("error", "NO_FORWARD_RUNNER", decl, "%s as the signal receiver does not reliably forward SIGTERM to the app it starts; run the app binary directly (node server.js)" % eff)
    elif pb in INTERP or (wraps and eff in INTERP):
        add("info", "PID1_NO_DEFAULT_HANDLER", decl, "%s runs as PID 1, where the kernel gives no default signal action; SIGTERM is ignored unless the app installs a handler. Consider 'docker run --init' or tini" % eff)
    if pid1 and not wraps and pid1.endswith((".sh", ".bash")) or (pid1 and pid1 in st["copies"]):
        src = st["copies"].get(pid1)
        cand = [os.path.join(ctx, src)] if src else [os.path.join(ctx, pid1.lstrip("/"))]
        for c in cand:
            if os.path.isfile(c):
                kind, ln = script_issue(c)
                rel = os.path.relpath(c, ctx)
                if kind == "noexec":
                    add("error", "WRAPPER_NO_EXEC", decl, "PID 1 is script %s which never uses exec; the final command stays a child and misses SIGTERM (last command at script line %d)" % (rel, ln))
                elif kind == "execnotlast":
                    add("warn", "EXEC_NOT_LAST", decl, "script %s uses exec at line %d but has later commands; check they are not dead code" % (rel, ln))
                break
        else:
            add("info", "WRAPPER_UNCHECKED", decl, "PID 1 is script %s but it was not found in the build context; exec usage not verified" % pid1)
    if st["stopsignal"]:
        sg = st["stopsignal"][1].upper()
        n = sg if sg.startswith("SIG") else "SIG" + sg
        if not (sg.isdigit() or n in SIGNALS):
            add("error", "BAD_STOPSIGNAL", st["stopsignal"][0], "STOPSIGNAL %s is not a recognised signal" % st["stopsignal"][1])
    return {"file": path, "stage": st["name"] or st["base"], "pid1": pid1, "argv": argv, "findings": F}


def render(r):
    out = ["%s (stage %s)" % (r["file"], r["stage"])]
    out.append("  effective argv: %s" % (json.dumps(r["argv"]) if r["argv"] else "(inherited)"))
    for f in sorted(r["findings"], key=lambda f: (-SEV[f["severity"]], f["line"])):
        out.append("  %-5s L%-3d %-22s %s" % (f["severity"].upper(), f["line"], f["code"], f["message"]))
    if not r["findings"]:
        out.append("  ok: SIGTERM can reach the app")
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(prog="sigpath", description=__doc__)
    p.add_argument("dockerfile", nargs="+")
    p.add_argument("--stage", help="analyze this named stage (default: last)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=["info", "warn", "error", "never"], default="error")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    res = [analyze(f, a.stage) for f in a.dockerfile]
    print(json.dumps(res, indent=2) if a.format == "json" else "\n".join(render(r) for r in res))
    if a.fail_on != "never":
        t = SEV[a.fail_on]
        if any(SEV[f["severity"]] >= t for r in res for f in r["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
