#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from pwn import *
import os
from pwncli import IO_FILE_plus_struct
from keystone import *
from capstone import *

bin_path = {bin_path}
if args.EXE or bin_path:
    exe = context.binary = ELF(args.EXE or bin_path)
else:
    exe = None

# context.terminal = "wt.exe wsl".split()
context.terminal = "cmd.exe /c start wt.exe -w 0 split-pane wsl.exe bash -c".split()
context.log_level = "debug" if args.DEBUG else "info"


libc_path = {libc_path}
ld_path = {ld_path}
libc = ELF(libc_path) if libc_path else (exe.libc if exe else None)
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


def debugger_args():
    if args.GEF:
        gef_path = os.path.expanduser(os.environ.get("GEF_PATH", "~/.local/share/gef/gef.py"))
        return ["-nx", "-ex", f"source {{gef_path}}"]
    return None


def start_local(argv=[], *a, **kw):
    """Execute the target binary locally"""
    kw["env"] = {{"SHELL": "/bin/sh"}}
    if args.GDB or args.GEF:
        return gdb.debug([exe.path] + argv, gdbscript=gdbscript, gdb_args=debugger_args(), *a, **kw)
    else:
        return process([exe.path] + argv, *a, **kw)


def start_remote(argv=[], *a, **kw):
    """Connect to the process on the remote host"""
    io = connect(host, port)
    if args.GDB or args.GEF:
        gdb.attach(io, gdbscript=gdbscript, gdb_args=debugger_args())
    return io


def start(argv=[], *a, **kw):
    """Start the exploit against the target."""
    if args.LOCAL or args.LOCAL_LIBC:
        return start_local(argv, *a, **kw)
    else:
        return start_remote(argv, *a, **kw)


def fasm(code, pp=True):
    ks = Ks(KS_ARCH_X86, KS_MODE_64 if context.arch == "amd64" else KS_MODE_32)
    if pp:
        code = cpp(code)
    encoding, _ = ks.asm(code)
    return bytes(encoding)


def fdisasm(code, vma=0x0):
    md = Cs(CS_ARCH_X86, CS_MODE_64 if context.arch == "amd64" else CS_MODE_32)
    instructions = []
    for i in md.disasm(code, vma):
        instructions.append(
            "0x{{:x}}:\t{{}}\t{{}}".format(i.address, i.mnemonic, i.op_str)
        )
    return "\n".join(instructions)


def ua(x):
    return int.from_bytes(x, "little")


def se(x):
    return str(x).encode()


def cyc(x):
    n = 8 if context.arch == "amd64" else 4
    return cyclic(x, n=n)


def solve_pow(crib=b"pwn.red"):
    if args.LOCAL:
        return
    with log.progress("Solving PoW..."):
        cmd = p.recvline_contains(crib).decode().strip()
        output = subprocess.check_output(cmd, shell=True)
        p.sendline(output)


def hoa(libc=libc, func=None, arg="sh", IO_target=None):
    func = libc.sym.system if func is None else func
    IO_target = libc.sym["_IO_2_1_stderr_"] if IO_target is None else IO_target
    return IO_FILE_plus_struct().house_of_apple2_execmd_when_exit(
        IO_target,
        libc.sym["_IO_wfile_jumps"],
        func,
        arg,
    )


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


_, host, port = "nc host port".split()

gdbscript = """
b *(main+0)
continue
""".format(**locals())

p = start()


p.interactive()
