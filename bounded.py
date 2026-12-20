"""POSIX bounded pipe capture for a trusted scanner process."""
import os
import selectors
import subprocess
import time


def run(args, *, cwd, timeout=30, limit=4_000_000):
    deadline = time.monotonic() + timeout
    with subprocess.Popen(args, cwd=cwd, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        buffers = {p.stdout: bytearray(), p.stderr: bytearray()}
        try:
            with selectors.DefaultSelector() as sel:
                for stream in buffers:
                    sel.register(stream, selectors.EVENT_READ)
                while sel.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args, timeout)
                    for event, _ in sel.select(remaining):
                        chunk = os.read(event.fd, 65536)
                        if not chunk:
                            sel.unregister(event.fileobj)
                            continue
                        buf = buffers[event.fileobj]
                        if len(buf) + len(chunk) > limit:
                            raise ValueError('scanner output limit exceeded')
                        buf.extend(chunk)
            code = p.wait(timeout=max(0, deadline-time.monotonic()))
            return subprocess.CompletedProcess(args, code, bytes(buffers[p.stdout]), bytes(buffers[p.stderr]))
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
