import ctypes
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, ttk

from . import archive, redact
from .archive import FaultError
from .capture import DNS_DEFAULT, TCP_DEFAULT, collect
from .compare import compare, format_lines
from .report import diagnose, report
from .watch import watch

FILE_TYPES = [("fault captures", "*.fault")]
INTRO = """Capture while the network works, and again when it breaks.
Then use Compare to see what changed.

Names and addresses are replaced with codes before anything is saved."""


def load(path):
    capture = archive.read(path)
    if capture.manifest.get("redacted"):
        return capture
    return redact.redact(capture, redact.load_key())


def compare_text(old, new):
    old, new = load(old), load(new)
    lines = format_lines(*compare(old, new)) or ["No differences."]
    return "\n".join([diagnose(new), "", "changes:", *lines])


def capture_to(path, progress):
    key = redact.load_key()
    capture = redact.redact(collect(DNS_DEFAULT, TCP_DEFAULT, progress=progress), key)
    archive.write(path, capture)
    return f"saved: {path}\n\n{report(capture)}"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if sys.platform == "win32":
        ctypes.windll.shcore.SetProcessDpiAwareness(1)

    window = tk.Tk()
    window.title("fault")
    icon = Path(__file__).resolve().parent.parent / "fault.ico"
    if sys.platform == "win32" and icon.is_file():
        window.iconbitmap(default=str(icon))
    scale = window.winfo_fpixels("1i") / 96
    window.geometry(f"{int(760 * scale)}x{int(560 * scale)}")

    bar = ttk.Frame(window, padding=8)
    bar.pack(fill="x")
    status = ttk.Label(window, padding=(8, 4), text="ready")
    status.pack(side="bottom", fill="x")
    scroll = ttk.Scrollbar(window)
    scroll.pack(side="right", fill="y")
    output = tk.Text(window, font=("Consolas", 10), wrap="none", padx=8, pady=8, yscrollcommand=scroll.set)
    output.pack(fill="both", expand=True)
    scroll.config(command=output.yview)

    def show(text):
        output.config(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", text)
        output.config(state="disabled")

    def run(label, work):
        result = []
        # Only the UI thread may touch widgets, so the worker leaves steps here.
        steps = [label]
        started = time.monotonic()

        def job():
            try:
                result.append((work(steps.append), "ready"))
            except FaultError as error:
                result.append((f"error: {error}", "failed"))
            except Exception as error:
                result.append((f"unexpected error: {error!r}", "failed"))

        def poll():
            if not result:
                status.config(text=f"{steps[-1]}... {int(time.monotonic() - started)} s")
                window.after(100, poll)
                return
            text, state = result[0]
            show(text)
            status.config(text=state)
            for button in buttons:
                button.state(["!disabled"])

        for button in buttons:
            button.state(["disabled"])
        threading.Thread(target=job, daemon=True).start()
        poll()

    def on_capture():
        path = filedialog.asksaveasfilename(
            title="Save capture",
            defaultextension=".fault",
            filetypes=FILE_TYPES,
            initialfile=f"capture-{datetime.now():%Y%m%d-%H%M%S}.fault",
        )
        if path:
            run("starting", lambda progress: capture_to(path, progress))

    def on_report():
        path = filedialog.askopenfilename(title="Open capture", filetypes=FILE_TYPES)
        if path:
            run("reading", lambda progress: report(load(path)))

    def on_compare():
        old = filedialog.askopenfilename(title="Older capture (working)", filetypes=FILE_TYPES)
        new = old and filedialog.askopenfilename(title="Newer capture (broken)", filetypes=FILE_TYPES)
        if new:
            run("comparing", lambda progress: compare_text(old, new))

    watching = threading.Event()

    def on_watch():
        if watch_button["text"] == "Stop":
            watching.set()
            return
        watching.clear()
        lines, failed = [], []

        def job():
            try:
                watch(lines.append, stop=watching)
            except Exception as error:
                failed.append(f"unexpected error: {error!r}")

        def poll(shown=0):
            alive = thread.is_alive()
            current = lines + failed
            if len(current) != shown:
                show("\n".join(current))
                output.see("end")
            if alive:
                window.after(500, poll, len(current))
                return
            watch_button.config(text="Watch")
            status.config(text="ready")
            for button in buttons:
                button.state(["!disabled"])

        for button in buttons:
            button.state(["disabled"])
        watch_button.config(text="Stop")
        status.config(text="watching the connection; leave this window open")
        thread = threading.Thread(target=job, daemon=True)
        thread.start()
        poll()

    def on_copy():
        window.clipboard_clear()
        window.clipboard_append(output.get("1.0", "end-1c"))
        status.config(text="copied")

    buttons = []
    for label, command in (
        ("Capture", on_capture),
        ("Report", on_report),
        ("Compare", on_compare),
    ):
        button = ttk.Button(bar, text=label, command=command)
        button.pack(side="left", padx=(0, 8))
        buttons.append(button)
    copy_button = ttk.Button(bar, text="Copy", command=on_copy)
    copy_button.pack(side="left", padx=(0, 8))
    watch_button = ttk.Button(bar, text="Watch", command=on_watch)
    watch_button.pack(side="left", before=copy_button, padx=(0, 8))

    show(INTRO)
    if len(argv) == 1:
        run("reading", lambda progress: report(load(argv[0])))
    elif len(argv) == 2:
        run("comparing", lambda progress: compare_text(*argv))
    window.mainloop()
