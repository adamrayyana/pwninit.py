#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from pwn import *

bin_path = {bin_path}
exe = context.binary = ELF(args.EXE or bin_path)
context.terminal = "wt.exe wsl".split()
context.log_level = "debug" if args.DEBUG else "info"
_, host, port = "nc host port".split()

libc_path = {libc_path}
ld_path = {ld_path}
libc = ELF(libc_path) if libc_path else exe.libc
ld = ELF(ld_path) if ld_path else None


class LogAddressHex:
    def __getattribute__(self, name):
        try:
            resolved = eval(name)
        except:
            error(f'"{{name}}" doesn\'t exist')
            return lambda: ...

        if hasattr(resolved, "address"):
            resolved = getattr(resolved, "address")

            if not resolved & 0xFFF:
                success(term.text.bold_green(f"{{name}}.address & 0xFFF == 0"))
            else:
                warn(term.text.bold_yellow(f"{{name}}.address & 0xFFF != 0"))

        info(term.text.blue(f"{{name}} : {{resolved:#x}}"))
        return lambda: ...


logx = LogAddressHex()


def start_local(argv=[], *a, **kw):
    """Execute the target binary locally"""
    kw["env"] = {{"SHELL": "/bin/sh"}}
    if args.GDB:
        return gdb.debug([exe.path] + argv, gdbscript=gdbscript, *a, **kw)
    else:
        return process([exe.path] + argv, *a, **kw)


def start_remote(argv=[], *a, **kw):
    """Connect to the process on the remote host"""
    io = connect(host, port)
    if args.GDB:
        gdb.attach(io, gdbscript=gdbscript)
    return io


def start(argv=[], *a, **kw):
    """Start the exploit against the target."""
    if args.LOCAL or args.LOCAL_LIBC:
        return start_local(argv, *a, **kw)
    else:
        return start_remote(argv, *a, **kw)


def ua(x):
    return int.from_bytes(x, "little")


def se(x):
    return str(x).encode()


def cyc(x):
    n = 8 if context.arch == "amd64" else 4
    return cyclic(x, n=n)


def s(*k, **a):
    p.send(*k, **a)


def sl(*k, **a):
    p.sendline(*k, **a)


def sa(*k, **a):
    p.sendafter(*k, **a)


def sla(*k, **a):
    p.sendlineafter(*k, **a)


def r(*k, **a):
    return p.recv(*k, **a)


def ru(*k, **a):
    return p.recvuntil(*k, **a)


def rl(*k, **a):
    return p.recvline(*k, **a)


def rlc(*k, **a):
    return p.recvline_contains(*k, **a)


def rlse(x=None):
    if x is None:
        return eval(p.recvline().split()[-1])
    return p.recvline_contains(x).split()[-1]


gdbscript = """
b *(main+0)
continue
""".format(**locals())

p = start()

p.interactive()
