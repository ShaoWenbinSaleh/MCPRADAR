"""Own the QEMU child until it exits or the supervising broker pipe closes."""

import selectors
import subprocess
import sys


def supervise(command, owner):
    # The parent supplies an already-validated, fixed broker-generated argv.
    # A private pipe is kept open exclusively by that parent. EOF also arrives
    # after SIGKILL, where Python cleanup handlers cannot run.
    with selectors.DefaultSelector() as selector:
        selector.register(owner, selectors.EVENT_READ)
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, close_fds=True)
        try:
            while process.poll() is None:
                if selector.select(timeout=0.25):
                    break
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


if __name__ == "__main__":
    supervise(sys.argv[1:], sys.stdin.buffer)
