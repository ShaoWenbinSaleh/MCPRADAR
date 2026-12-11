"""Measure the production offline wall deadline with a sleeping, owned worker stand-in."""

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from mcp_radar import __version__
from mcp_radar.isolation import inspect_file, worker_command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if sys.platform not in ("darwin", "linux"):
        parser.error("This fixture uses the sandbox-exec or bubblewrap Python worker.")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "owned-placeholder.bin"
        path.write_bytes(b"owned placeholder")
        command = worker_command("binary", path)
        if Path(command[0]).name not in {"sandbox-exec", "bwrap"}:
            parser.error("A native sandbox is required for the timing fixture.")
        # Replace only the parser body; use the ordinary host sandbox, parent and timer.
        command[command.index("-c") + 1] = "import time; time.sleep(240)"
        start = time.monotonic()
        with patch("mcp_radar.isolation.worker_command", return_value=command):
            result = inspect_file("binary", path)
        seconds = time.monotonic() - start
        assert 179.5 <= seconds < 195
        assert result["coverage"]["static_inspection"] == "failed"
        args.output.write_text(
            json.dumps(
                {
                    "cliVersion": __version__,
                    "os": sys.platform,
                    "sandbox": Path(command[0]).name,
                    "fixture": "owned sleeping process; actual parent deadline; artifact contents never executed",
                    "elapsedSeconds": round(seconds, 3),
                    "result": result,
                },
                indent=2,
            )
            + "\n"
        )


if __name__ == "__main__":
    main()
