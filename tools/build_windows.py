"""Build the release files, the same way locally and on GitHub Actions.

    python tools/build_windows.py

Needs PyInstaller (pip install pyinstaller). Output, for version X from cryptosunset.py:
    dist/CryptoSunset-X-windows-x64.exe   the app as one Windows program; no Python needed
    dist/cryptosunset-X.py                the same tool as one Python file, for Windows, Linux and macOS
    dist/SHA256SUMS.txt                   check a download with:  certutil -hashfile FILE SHA256  (Windows)
                                                                   sha256sum -c SHA256SUMS.txt     (Linux, macOS)
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD, DIST = os.path.join(ROOT, "build"), os.path.join(ROOT, "dist")


def version():
    with open(os.path.join(ROOT, "cryptosunset.py"), encoding="utf-8") as fh:
        return re.search(r'^VERSION = "([^"]+)"', fh.read(), re.M).group(1)


def version_file(ver, path):
    t = tuple([int(x) for x in re.findall(r"\d+", ver)[:3]] + [0])
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'CryptoSunset'),
      StringStruct('FileDescription', 'CryptoSunset - which certificates will renewal fix, and which will it not?'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'CryptoSunset'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', 'CryptoSunset.exe'),
      StringStruct('ProductName', 'CryptoSunset'),
      StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ver = version()
    shutil.rmtree(BUILD, ignore_errors=True)
    shutil.rmtree(DIST, ignore_errors=True)
    os.makedirs(BUILD)
    os.makedirs(DIST)
    vf = os.path.join(BUILD, "version.txt")
    version_file(ver, vf)
    exe = f"CryptoSunset-{ver}-windows-x64"
    # Only the standard library is used. Network and test modules are never needed, so they stay out of the
    # program. (urllib.parse and email stay: Python's own pathlib and importlib load them.)
    excludes = ["unittest", "pydoc", "doctest", "http", "xmlrpc", "ssl", "socket", "asyncio"]
    cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--windowed", "--noconfirm", "--clean",
           "--name", exe, "--icon", os.path.join(ROOT, "assets", "cryptosunset.ico"), "--version-file", vf,
           "--distpath", DIST, "--workpath", os.path.join(BUILD, "work"), "--specpath", BUILD]
    for m in excludes:
        cmd += ["--exclude-module", m]
    subprocess.run(cmd + [os.path.join(ROOT, "cryptosunset.py")], check=True, cwd=ROOT)
    shutil.copy(os.path.join(ROOT, "cryptosunset.py"), os.path.join(DIST, f"cryptosunset-{ver}.py"))
    names = sorted(n for n in os.listdir(DIST) if n != "SHA256SUMS.txt")
    with open(os.path.join(DIST, "SHA256SUMS.txt"), "w", newline="\n") as fh:
        for n in names:
            fh.write(f"{sha256(os.path.join(DIST, n))}  {n}\n")
    for n in names + ["SHA256SUMS.txt"]:
        print(f"{os.path.getsize(os.path.join(DIST, n)):>12,}  dist/{n}")


if __name__ == "__main__":
    main()
