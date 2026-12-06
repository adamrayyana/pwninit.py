import os
import shutil
import subprocess

import pytest
from elftools.elf.elffile import ELFFile

import elfutils
import pwninit


def read_needed(path):
    with open(path, "rb") as f:
        return elfutils.get_needed(ELFFile(f))


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc is required")
def test_patches_transitive_shared_library_dependency(tmp_path, monkeypatch):
    child_source = tmp_path / "child.c"
    parent_source = tmp_path / "parent.c"
    child = tmp_path / "libchild.so"
    parent = tmp_path / "libparent.so"

    child_source.write_text("int child(void) { return 42; }\n")
    parent_source.write_text(
        "extern int child(void);\nint parent(void) { return child(); }\n"
    )
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-Wl,-soname,libchild.so",
            "-o",
            os.fspath(child),
            os.fspath(child_source),
        ],
        check=True,
    )
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-Wl,-soname,libparent.so",
            "-Wl,--no-as-needed",
            f"-L{tmp_path}",
            "-lchild",
            "-o",
            os.fspath(parent),
            os.fspath(parent_source),
        ],
        check=True,
    )

    libraries = {
        "libparent": os.fspath(parent),
        "libchild": os.fspath(child),
    }
    paths, missing = pwninit.find_library_dependencies(
        ["libparent.so"], libraries
    )

    assert paths == [os.fspath(parent), os.fspath(child)]
    assert missing == ["libc.so.6"]

    monkeypatch.chdir(tmp_path)
    pwninit.patch_library_dependencies(paths, libraries)

    needed = read_needed(parent)
    assert "./libchild" in needed
    assert "libchild.so" not in needed
    assert (tmp_path / "libchild").resolve() == child.resolve()
