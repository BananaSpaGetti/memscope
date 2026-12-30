"""
A small window with a number in it, to try memscope on.

    py practice.py

It holds one coin count in its own memory and shows whatever that memory says. Find it with
memscope, write a new number there, and the window changes. Nothing is saved or sent anywhere.
"""

import ctypes
import os
import random
import tkinter as tk

coins = ctypes.c_int32(random.randint(2000, 9000))     # one fixed address, like a C variable
start = ctypes.c_int32(coins.value)                     # the same number, but this one never changes
raw = (ctypes.c_uint8 * 4).from_buffer(coins)          # the same four bytes, to watch for changes

window = tk.Tk()
window.title("memscope practice")
window.configure(padx=28, pady=20)
window.minsize(440, 0)

number = tk.Label(window, font=("Segoe UI", 54, "bold"))
number.pack(pady=0)
tk.Label(window, text="coins   (you started with %d)" % start.value, font=("Segoe UI", 14)).pack()

buttons = tk.Frame(window)
buttons.pack(pady=14)
note = tk.Label(window, font=("Segoe UI", 11))
note.pack()
tk.Label(window, text="py memscope.py scan %d" % os.getpid(), font=("Consolas", 14)).pack(pady=(10, 0))

shown = None


def show(message):
    global shown
    shown = tuple(raw)
    number.config(text=str(coins.value))
    note.config(text=message)
    # Python leaves the number it just printed behind in freed memory, where a scan would
    # find it as one more match that follows every change. Filling that memory with other
    # numbers clears it, so a second search leaves only `coins`.
    list(range(10**6, 10**6 + 500))


def change(low, high):
    coins.value += random.randint(low, high)
    show("")


def watch():
    """Notice a write that did not come from the buttons."""
    if tuple(raw) != shown:
        show("That came from outside this program. You found it!")
    window.after(100, watch)


tk.Button(buttons, text="Earn", width=10, font=("Segoe UI", 12),
          command=lambda: change(50, 400)).pack(side="left", padx=6)
tk.Button(buttons, text="Spend", width=10, font=("Segoe UI", 12),
          command=lambda: change(-400, -50)).pack(side="left", padx=6)

show("Keep this window open and scan for the number above.")
watch()
window.mainloop()
