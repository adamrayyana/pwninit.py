
import sys
import pwninit

strings = [
    "GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.1) stable release version 2.35.\n",
    "GNU C Library (Debian GLIBC 2.36-9+deb12u3) stable release version 2.36.\n",
    "GNU C Library (GNU libc) stable release version 2.42.\n",
    "GNU C Library (GNU libc) stable release version 2.37.\n",
]

print(f"{'Raw String':<80} | {'is_custom':<10} | {'pkgversion':<30}")
print("-" * 125)

for s in strings:
    # Use the logic from pwninit.get_libc_version loop
    parts = s.encode().split(b"GNU C Library ", 1)
    if len(parts) == 2:
        # Mocking what pwninit does
        line = parts[1].decode()
        # But LibcVersion expects the line AFTER "GNU C Library " or the full line?
        # In pwninit.py:
        # 506: parts = line.split(b"GNU C Library ", 1)
        # 508: version = LibcVersion(parts[1].decode(), arch)
        # So it passes the part AFTER "GNU C Library ".
        
        # But LibcVersion __init__ does:
        # 32: match = re.match(r"(?:GNU C Library )?(?:\((.+?)\) )?([a-z]+) release version (\d+(?:\.\d+)+)", self.raw)
        
        # Wait, if we pass parts[1], it does NOT start with "GNU C Library ".
        # Let's see what parts[1] is for the first string.
        # "GNU C Library (Ubuntu...)" split by "GNU C Library " -> "", "(Ubuntu...)"
        # So parts[1] is "(Ubuntu...)..."
        
        # The regex has (?:GNU C Library )? at start. So it handles optional prefix.
        
        v = pwninit.LibcVersion(line, "amd64")
        print(f"{s.strip():<80} | {str(v.is_custom):<10} | {str(v.pkgversion):<30}")
    else:
        print(f"Failed to split: {s.strip()}")
