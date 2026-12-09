"""Windows entry for the Table 7 extension. --check-only never enters the measured runner.

Start with the pinned 64-bit CPython and -B. Spawned roles select the same wire suite as
the published entry point before unpickling their target. No role enters the controller.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT.parents[1] / "runs" / "n100_scale"
CORE = ROOT.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(CORE))


class ConsoleLog:
    """Immediately mirror controller and role streams to one append-only UTF-8 run log."""

    def __init__(self, stream, log):
        """Keep the original console for input prompts and a separate append handle for the log."""
        self.stream, self.log = stream, log

    def write(self, text):
        """Flush the log on each write, including partial progress lines and error messages."""
        self.log.write(text)
        self.log.flush()
        if self.stream is not None:
            self.stream.write(text)
            self.stream.flush()
        return len(text)

    def flush(self):
        """Synchronize both streams when Python or multiprocessing flushes the console."""
        self.log.flush()
        if self.stream is not None:
            self.stream.flush()

    def __getattr__(self, name):
        """Delegate console properties, including isatty and fileno, to the original stream."""
        return getattr(self.stream, name)


def attach_log():
    """Open this process's shared UTF-8 log in append mode, retaining ordinary console I/O."""
    log = (OUTPUT / "run_console.log").open("a", encoding="utf-8", buffering=1, errors="backslashreplace")
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
        setattr(sys, name, ConsoleLog(stream, log))


def bind_suite():
    """Select native P-256/Fischlin admission in the controller and in each Windows spawn import."""
    from run_online_profile import select_suite
    select_suite()


if __name__ == "__mp_main__":
    attach_log()
    bind_suite()


def highlight(text, color):
    """Temporarily set the Win32 console foreground while keeping the log free of escape codes."""
    import ctypes
    import msvcrt
    if not sys.stdout.isatty():
        print(text)
        return
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdout.fileno()))
    info = ctypes.create_string_buffer(32)
    if not kernel.GetConsoleScreenBufferInfo(handle, info):
        print(text)
        return
    previous = ctypes.c_ushort.from_buffer(info, 8).value
    kernel.SetConsoleTextAttribute(handle, (previous & 0xFFF0) | color)
    try:
        print(text)
    finally:
        kernel.SetConsoleTextAttribute(handle, previous)


def lock_controller():
    """Lock one byte for the process lifetime. Windows releases it even after an abrupt exit."""
    import msvcrt
    OUTPUT.mkdir(parents=True, exist_ok=True)
    lock = (OUTPUT / ".controller.lock").open("a+b")
    if lock.tell() == 0:
        lock.write(b"0")
        lock.flush()
    lock.seek(0)
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        lock.close()
        raise RuntimeError("无法锁定输出目录。请检查是否已有 VIRA N100 窗口在运行。") from exc
    return lock


def main(arguments):
    """Use the activated Python environment. Measuring a population requires an explicit run switch."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check-only", action="store_true", help="check the original Windows runtime and designs")
    modes.add_argument("--pilot-only", action="store_true", help="measure the first History session")
    modes.add_argument("--run", action="store_true", help="measure or resume all six sessions")
    options = parser.parse_args(arguments)
    if sys.platform != "win32" or sys.version_info[:3] != (3, 12, 14):
        parser.error("The measured runner requires Windows and CPython 3.12.14. Use verify_n100.py for portable checks.")
    with lock_controller():
        attach_log()
        from n100_controller import run_controller
        return run_controller([] if options.run else arguments, bind_suite, highlight)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
