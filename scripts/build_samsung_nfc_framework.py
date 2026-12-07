#!/usr/bin/env python3
"""Build the r11q NFC framework while preserving the stock Binder interfaces."""

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
APKTOOL = ROOT / "refs/mysticgsi/tools/apktool/apktool.jar"
# HONOR settings use these APIs to select an OEM secure-element route.
# Samsung owns its routing configuration. Return the donor's unsupported
# result for the queries and leave Samsung's routing alone for the setter.
METHODS = {
    "getSelectedCardEmulation()I": "    .locals 1\n    const/4 v0, -0x1\n    return v0",
    "getSupportCardEmulation()I": "    .locals 1\n    const/4 v0, -0x1\n    return v0",
    "selectCardEmulation(I)V": "    .locals 0\n    return-void",
}


def main(stock: Path, output: Path) -> None:
    with TemporaryDirectory(dir=ROOT / "work", prefix="nfc-framework-") as temp:
        work = Path(temp)
        decoded = work / "decoded"
        assembled = work / "rebuilt.jar"
        cmd = ["java", "-Xmx800m", "-jar", str(APKTOOL)]
        subprocess.run(cmd + ["d", "-f", "-r", str(stock), "-o", str(decoded)], check=True)
        adapter = decoded / "smali/android/nfc/NfcAdapter.smali"
        source = adapter.read_text()
        for signature, body in METHODS.items():
            if f" {signature}\n" in source:
                raise SystemExit(f"Stock framework unexpectedly declares {signature}")
            source += f"\n.method public whitelist {signature}\n{body}\n.end method\n"
        adapter.write_text(source)
        subprocess.run(cmd + ["b", str(decoded), "-o", str(assembled)], check=True)
        with ZipFile(stock) as original, ZipFile(assembled) as dex, ZipFile(output, "w") as result:
            for info in original.infolist():
                content = dex.read("classes.dex") if info.filename == "classes.dex" else original.read(info.filename)
                result.writestr(info, content)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: build_samsung_nfc_framework.py STOCK_FRAMEWORK_JAR OUTPUT_JAR")
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
