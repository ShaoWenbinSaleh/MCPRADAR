"""Read-only, no-network workers. Input names never become executable commands."""

import json
import os
import shutil
import signal
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path


def worker_command(kind, path):
    package = Path(__file__).resolve().parent.parent
    # -I ignores PYTHONPATH/user site and never imports modules from the input directory.
    libraries = Path(sysconfig.get_path("platlib")).resolve()
    adapters = [
        libraries / name
        for name in (
            "tree_sitter",
            "tree_sitter_javascript",
            "tree_sitter_typescript",
            "tree_sitter_go",
            "tree_sitter_rust",
            "tree_sitter_swift",
            "lief",
            "capstone",
        )
    ]
    bootstrap = (
        "import sys;sys.path[:0]=sys.argv[1:3];del sys.argv[1:3];"
        "from mcp_radar.isolation import worker;worker()"
    )
    # Suppress site initialization and .pth execution, including in a user's virtualenv.
    inner = [
        str(Path(sys.executable).resolve()),
        "-I",
        "-S",
        "-B",
        "-c",
        bootstrap,
        str(package),
        str(libraries),
        kind,
        str(path),
    ]
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        # The Python interpreter and the macOS dynamic loader require system libraries.
        allowed = [
            "/System",
            "/usr/lib",
            "/private/var/db/timezone",
            "/Library/Apple",
            str(Path(sys.base_prefix).resolve()),
            str(package / "mcp_radar"),
        ]
        if str(Path(sys.executable).resolve()).startswith("/opt/homebrew/"):
            allowed.extend(
                ["/opt/homebrew/Cellar", "/opt/homebrew/opt", "/opt/homebrew/lib"]
            )
        allowed.extend(str(p) for p in adapters if p.is_dir())
        rules = " ".join("(subpath " + json.dumps(p) + ")" for p in allowed)
        policy = (
            "(version 1)(deny default)(allow sysctl-read)(allow process-info*)"
            "(allow mach-lookup)(allow file-read-metadata)(allow signal (target self))"
            "(allow process-exec (literal "
            + json.dumps(str(Path(sys.executable).resolve()))
            + ") (literal "
            + json.dumps(
                str(
                    Path(sys.base_prefix).resolve()
                    / "Resources/Python.app/Contents/MacOS/Python"
                )
            )
            + "))"
            '(allow file-read* (literal "/") (literal "/dev/null") (literal "/dev/urandom") (literal '
            + json.dumps(str(path.resolve()))
            + ") (literal "
            + json.dumps(str(package))
            + ") (literal "
            + json.dumps(str(libraries))
            + ") "
            + rules
            + ")"
        )
        return ["/usr/bin/sandbox-exec", "-p", policy, *inner]
    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        args = [
            "bwrap",
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
        # Bind the interpreter and trusted module tree, never the workspace or home.
        for root in dict.fromkeys(
            [
                "/usr",
                "/lib",
                "/lib64",
                "/bin",
                sys.base_prefix,
                str(package / "mcp_radar"),
                *map(str, adapters),
            ]
        ):
            if Path(root).exists():
                args += ["--ro-bind", root, root]
        return [*args, "--ro-bind", str(path), str(path), *inner]
    if shutil.which("docker"):
        from . import __version__

        return [
            "docker",
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=32",
            "--memory=2g",
            "--cpus=1",
            "--mount",
            f"type=bind,src={path.resolve()},dst=/artifact/{path.name},readonly",
            f"mcp-radar-inspector:{__version__}",
            kind,
            "/artifact/" + path.name,
        ]
    raise PermissionError(
        "No sandbox-exec, bubblewrap or local Docker inspector available"
    )


def worker():
    import resource

    # Also cap wall time inside a Docker worker if its client exits before cleanup.
    signal.alarm(180)
    resource.setrlimit(resource.RLIMIT_CPU, (175, 180))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    kind, value = sys.argv[1:]
    if kind == "npm":
        from .npm import audit_npm

        result = audit_npm(value)
    else:
        from .artifacts import audit_artifact

        result = audit_artifact(kind, Path(value))
    from .build_identity import scanner_digest

    result["inspectorDigest"] = scanner_digest()
    print(json.dumps(result, allow_nan=False))


def inspect_file(kind, path):
    command = worker_command(kind, path)
    with tempfile.TemporaryDirectory() as temp:
        if command[0] == "docker":
            # Keep the private workspace blob 0600. Only this disposable read-only
            # copy needs to be readable by the container's unprivileged UID.
            suffix = path.suffix.lower()
            if suffix not in {
                ".whl",
                ".asarset",
                ".asar",
                ".vsix",
                ".mcpb",
                ".dxt",
                ".tgz",
                ".gz",
            }:
                suffix = ".tgz" if kind == "npm" else ".bin"
            copy = Path(temp) / ("input" + suffix)
            shutil.copyfile(path, copy)
            copy.chmod(0o444)
            command = worker_command(kind, copy)
        env = {"PATH": os.defpath, "LC_ALL": "C"}
        command[0] = shutil.which(command[0]) or command[0]
        if command[0].endswith(("docker", "docker.exe")):
            env.update(
                {
                    k: os.environ[k]
                    for k in (
                        "HOME",
                        "USERPROFILE",
                        "SYSTEMROOT",
                        "DOCKER_HOST",
                        "DOCKER_CONTEXT",
                    )
                    if k in os.environ
                }
            )
        try:
            run = subprocess.run(
                command,
                env=env,
                check=False,
                cwd=Path(temp).anchor,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            return _timeout_report(kind, "180-second wall-clock budget reached")
    # Docker returns the conventional shell encoding of a terminating signal.
    for value, reason in (
        (getattr(signal, "SIGALRM", 14), "180-second wall-clock budget reached"),
        (getattr(signal, "SIGXCPU", 24), "static worker CPU budget reached"),
    ):
        if run.returncode in {-value, 128 + value}:
            return _timeout_report(kind, reason)
    if run.returncode != 0:
        if b"sandbox" in run.stderr or b"bwrap:" in run.stderr or run.returncode == 125:
            raise PermissionError("Operating system denied the offline worker sandbox")
        raise ValueError("Offline inspector failed; artifact was not executed")
    result = json.loads(run.stdout)
    result.setdefault("inspectorDigest", None)  # Legacy container image
    return result


def _timeout_report(kind, reason):
    return {
        "source": {"kind": kind},
        "inspectorDigest": None,
        "coverage": {"runtime": "not_run", "static_inspection": "failed"},
        "findings": [],
        "details": {"error": {"stage": "offline_inspection", "reason": reason}},
    }
