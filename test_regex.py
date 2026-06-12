
import re

strings = [
    "GNU C Library (GNU libc) (Ubuntu GLIBC 2.42-0ubuntu1) stable release version 2.42.",
    "GNU C Library (Ubuntu GLIBC 2.42-0ubuntu1) (GNU libc) stable release version 2.42.",
    "GNU C Library (GNU libc) stable release version 2.42."
]

regex = r"(?:GNU C Library )?(?:\((.+?)\) )?([a-z]+) release version (\d+(?:\.\d+)+)"

print(f"{'String':<80} | {'Match':<5} | {'Group 1 (PkgVersion)'}")
print("-" * 120)

for s in strings:
    match = re.match(regex, s)
    if match:
        print(f"{s[:75]:<80} | {'Yes':<5} | {match.group(1)}")
    else:
        print(f"{s[:75]:<80} | {'No':<5} | -")
