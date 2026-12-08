"""Show the 0.11 AlgoGuard window (branch code) on a folder, put it in a given Updates state, and
save a PNG of it with Windows' PrintWindow. Reads the folder's status only; changes nothing.

    python window_shot.py <0.11 work folder> <AlgoGuard folder> <state> <out.png>
    state: available | current | unchecked
"""
import ctypes
import ctypes.wintypes as wt
import importlib.machinery
import importlib.util
import struct
import sys
import zlib
from pathlib import Path

code, folder, state, out = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
sys.path.insert(0, str(code))
import launcher_core as core  # noqa: E402
import launcher_update as update  # noqa: E402

loader = importlib.machinery.SourceFileLoader("algoguard_launcher",
                                              str(code / "algoguard_launcher.pyw"))
spec = importlib.util.spec_from_loader("algoguard_launcher", loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)

import tkinter as tk  # noqa: E402

core.own_taskbar_button()
root = tk.Tk()
window = module.LauncherWindow(root, folder)
states = {
    "available": update.UpdateState("available", "0.11.1 available (you have 0.11.0): press Update",
                                    update.Release("0.11.1", "b" * 40)),
    "current": update.UpdateState("current", "Up to date (0.11.0)"),
    "unchecked": update.UpdateState("unchecked", "Not checked: no answer from GitHub"),
}
window.update_status = states[state]
window.refresh()


def shoot():
    root.update()
    hwnd = int(root.wm_frame(), 16)
    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32
    rect = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    width, height = rect.right - rect.left, rect.bottom - rect.top
    screen = user32.GetDC(0)
    memory = gdi32.CreateCompatibleDC(screen)
    bitmap = gdi32.CreateCompatibleBitmap(screen, width, height)
    gdi32.SelectObject(memory, bitmap)
    user32.PrintWindow(hwnd, memory, 2)  # PW_RENDERFULLCONTENT
    header = struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 32, 0, 0, 0, 0, 0, 0)
    buffer = ctypes.create_string_buffer(width * height * 4)
    gdi32.GetDIBits(memory, bitmap, 0, height, buffer, header, 0)
    gdi32.DeleteObject(bitmap)
    gdi32.DeleteDC(memory)
    user32.ReleaseDC(0, screen)
    raw = buffer.raw
    rows = b"".join(b"\0" + bytes(px for i in range(y * width * 4, (y + 1) * width * 4, 4)
                                  for px in (raw[i + 2], raw[i + 1], raw[i]))
                    for y in range(height))

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    out.write_bytes(b"\x89PNG\r\n\x1a\n"
                    + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))
    print(f"{out} {width}x{height} update button: {window.buttons['update']['state']}")
    root.destroy()


root.after(1500, shoot)
root.mainloop()
