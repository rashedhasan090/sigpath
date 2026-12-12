# sigpath

Replays what actually becomes **PID 1** in a Dockerfile and tells you whether `docker stop` (SIGTERM) can reach your app, or whether the container will hang for 10 seconds and get SIGKILLed.

## What's novel

Existing Dockerfile linters check instruction style one line at a time. sigpath instead *resolves* the effective command the way Docker does, then follows the process chain:

- merges ENTRYPOINT + CMD (shell form ENTRYPOINT swallows CMD; last instruction wins; per-stage; `SHELL` overrides)
- reproduces Docker's quirk that **invalid-JSON "exec form"** (e.g. `CMD ['a','b']`) silently falls back to `/bin/sh -c`
- detects exec-form args with `$VAR` that never expand
- decides who PID 1 is (`sh -c`, an init like tini, `npm`, a bare interpreter)
- opens the wrapper script you `COPY` in from the build context and checks whether it ends with `exec`
- validates `STOPSIGNAL`

Pure stdlib Python 3, offline, no Docker daemon needed.

## Install / run

```
git clone https://github.com/rashedhasan090/sigpath && cd sigpath
python3 sigpath.py path/to/Dockerfile [more files] [--stage NAME] [--format json] [--fail-on warn]
```

Exit code is 1 when a finding meets `--fail-on` (default `error`), so it works as a CI gate.

## Demo

```
$ python3 sigpath.py examples/bad/Dockerfile examples/good/Dockerfile
examples/bad/Dockerfile (stage node:20-slim)
  effective argv: ["/bin/sh", "-c", "./migrate.sh && node server.js"]
  ERROR L6   SIGNAL_SWALLOWED  PID 1 is sh -c running a compound command ...
  ERROR L8   BAD_STOPSIGNAL    STOPSIGNAL SIGTERMM is not a recognised signal
  WARN  L7   CMD_IGNORED       ENTRYPOINT is shell form (line 6), so CMD ... ignored
examples/good/Dockerfile (stage node:20-slim)
  effective argv: ["tini", "--", "node", "server.js"]
  ok: SIGTERM can reach the app
```

## Findings

| code | severity | meaning |
|---|---|---|
| SIGNAL_SWALLOWED | error | `sh -c a && b` as PID 1; no exec |
| SHELL_WRAPPER | warn | `sh -c cmd` may not forward signals |
| WRAPPER_NO_EXEC | error | entry script never `exec`s the app |
| EXEC_NOT_LAST | warn | exec followed by more commands |
| NO_FORWARD_RUNNER | error | npm/yarn/pnpm/npx receive the signal |
| PID1_NO_DEFAULT_HANDLER | info | bare interpreter as PID 1 ignores SIGTERM without a handler |
| CMD_IGNORED | warn | shell-form ENTRYPOINT discards CMD |
| BAD_JSON_EXEC | warn | invalid JSON array silently becomes shell form |
| EXEC_NO_EXPAND | warn | `$VAR` in exec form is literal |
| BAD_STOPSIGNAL | error | unknown STOPSIGNAL |
| SHADOWED_CMD / SHADOWED_EP | info | earlier instruction overridden |

## Tests

```
python3 -m unittest discover -s tests -v
```

MIT licensed.
