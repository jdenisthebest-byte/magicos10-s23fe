#!/usr/bin/env python3
"""Apply MagicOS 10-adapted OneOS container safety patches to services.jar smali.

Handles the 4 OneOS patches where HONOR MagicOS 10 smali differs slightly
from AOSP/ColorOS/Pixel, plus LocalDisplayAdapter fallback:
1. guest_storage_guards (MagicOS UserDataPreparer uses HwPackageManagerServiceUtils)
2. guest_no_apex_installs (HONOR adds getInstalledHepInfo read + installHep/uninstallHep)
3. guest_app_id_offset (HONOR adds HnReserveUidsHelper + retryNewUserIdLPw)
4. display_mode_specs (MagicOS LocalDisplayAdapter uses v0/v7/v9/v10 registers)

All edits are idempotent and fail closed if expected anchors are missing.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

# --- 1. Storage guards -------------------------------------------------------
VOLD_METHODS = (
    "destroyUserStorage", "prepareUserStorage", "format", "partition",
    "forgetPartition", "moveStorage", "onUserRemoved", "abortChanges",
    "startCheckpoint", "shutdown", "sdlockErase",
)
INSTALLD_METHODS = (
    "destroyUserData", "destroyAppData", "clearAppData",
    "clearAppDataWithPreservedCacheEntries", "destroyAppDataSnapshot",
    "destroyCeSnapshotsNotSpecified", "destroyPccData", "rmPackageDir",
    "cleanupInvalidPackageDirs", "moveCompleteApp", "moveAppDataPath",
    "copyAppDataPath", "migrateAppData", "restoreAppDataSnapshot",
    "onPrivateVolumeRemoved", "freeCache", "reconcileSdkData",
)
KEYSTORE_METHODS = (
    "clearNamespace", "onUserRemoved", "onUserLskfRemoved", "onUserAdded",
    "migrateKeyNamespace", "initUserSuperKeys", "deleteAllKeys",
)

VOID_CALL = re.compile(
    r"^\s*invoke-interface(?:/range)? \{[^}]*\}, "
    r"Landroid/os/(IVold|IInstalld);->(\w+)\([^)]*\)V\s*$"
)
KEYSTORE_CALL = re.compile(
    r"^\s*invoke-static(?:/range)? \{[^}]*\}, "
    r"Landroid/security/AndroidKeyStoreMaintenance;->(\w+)\([^)]*\)([IV])\s*$"
)
DESTROY_LI = re.compile(
    r"^\.method (?:public |final )*destroyUserDataLI\(Ljava/lang/String;II\)V$"
)
HONOR_PREPARE_FAIL = re.compile(
    r"^(\s*)invoke-static \{([vp]\d+)\}, "
    r"Lcom/android/server/pm/HwPackageManagerServiceUtils;->"
    r"reportPmsPrepareUserDataFailed\(Landroid/content/Context;\)V\s*$"
)
WIPE_CALL = re.compile(
    r"^(\s*)invoke-static \{([vp]\d+), ([vp]\d+)\}, Landroid/os/RecoverySystem;->"
    r"rebootPromptAndWipeUserData\(Landroid/content/Context;Ljava/lang/String;\)V\s*$"
)

# --- 2. APEX guards ----------------------------------------------------------
APEX_BASE = "Lcom/android/server/pm/ApexManager;"
APEX_IMPL = "Lcom/android/server/pm/ApexManager$ApexManagerImpl;"
APEXD = "Landroid/apex/IApexService;"
PME = "Lcom/android/server/pm/PackageManagerException;"
PME_INIT = f"{PME}-><init>(ILjava/lang/String;)V"
APEX_WHY = "APEX changes are the phone's; not from the guest"

APEX_RETURN_VOID = (
    "markStagedSessionReady(I)V",
    "markStagedSessionSuccessful(I)V",
    "markBootCompleted()V",
    "reserveSpaceForCompressedApex(Landroid/apex/CompressedApexInfoList;)V",
)
APEX_RETURN_FALSE = (
    "abortStagedSession(I)Z",
    "revertActiveSessions()Z",
    "snapshotCeData(IILjava/lang/String;)Z",
    "restoreCeData(IILjava/lang/String;)Z",
    "destroyDeSnapshots(I)Z",
    "destroyCeSnapshots(II)Z",
    "destroyCeSnapshotsNotSpecified(I[I)Z",
    "uninstallApex(Ljava/lang/String;)Z",
)
APEX_RETURN_NEG1 = (
    "installHep(Ljava/lang/String;)I",
    "uninstallHep(Ljava/lang/String;I)I",
)
APEX_THROW = {
    "submitStagedSession(Landroid/apex/ApexSessionParams;)Landroid/apex/ApexInfoList;": "-0x16",
    "installPackage(Ljava/io/File;Z)Landroid/apex/ApexInfo;": "-0x6e",
}
APEX_UNSUPPORTED = "isApexSupported()Z"
APEX_TARGETS = (
    (APEX_UNSUPPORTED,)
    + APEX_RETURN_VOID
    + APEX_RETURN_FALSE
    + APEX_RETURN_NEG1
    + tuple(APEX_THROW)
)
APEX_READS = {
    "getActivePackages",
    "getAllPackages",
    "getActivePackage",
    "getSessions",
    "getStagedSessionInfo",
    "getStagedApexInfos",
    "calculateSizeForCompressedApex",
    "getInstalledHepInfo",
}
APEX_HEADER = re.compile(r"^\.method ((?:[a-z-]+ )*)([^\s(]+\([^)]*\)\S+)$")
APEX_CONCRETE = {"private", "public", "protected", "final", "synchronized", "declared-synchronized"}
APEX_CALL = re.compile(
    r"^\s*invoke-interface(?:/range)? \{[^}]*\}, " + re.escape(APEXD) + r"->(\w+)\("
)
APEX_ANY_CALL = re.compile(re.escape(APEXD) + r"->(\w+)\(")


def top_dir(root: str, path: str) -> str:
    return os.path.relpath(path, root).split(os.sep)[0]


def apply_storage_guards(root: str) -> set[str]:
    changed_dirs: set[str] = set()
    counts: dict[str, int] = {}
    preparer_done = False
    quota_done = False
    sms_done = False

    preparer_suffix = os.path.join("com", "android", "server", "pm", "UserDataPreparer.smali")
    sms_suffix = os.path.join("com", "android", "server", "StorageManagerService.smali")
    sss_suffix = os.path.join("com", "android", "server", "usage", "StorageStatsService.smali")

    for dirpath, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".smali"):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            rel_no_dex = rel.split(os.sep, 1)[-1]
            if rel_no_dex.startswith((
                os.path.join("android", "os", "IVold"),
                os.path.join("android", "os", "IInstalld"),
            )):
                continue
            with open(path) as f:
                lines = f.read().split("\n")
            dirty = False

            for i, line in enumerate(lines):
                m = VOID_CALL.match(line)
                if m and m.group(2) in (VOLD_METHODS if m.group(1) == "IVold" else INSTALLD_METHODS):
                    lines[i] = (
                        f"    # OneOS: {m.group(1)}.{m.group(2)} dropped (would act on the phone's data)\n"
                        "    nop"
                    )
                    key = f"{m.group(1)}.{m.group(2)}"
                    counts[key] = counts.get(key, 0) + 1
                    dirty = True
                    continue
                km = KEYSTORE_CALL.match(line)
                if km and km.group(1) in KEYSTORE_METHODS:
                    lines[i] = (
                        f"    # OneOS: AndroidKeyStoreMaintenance.{km.group(1)} dropped (shared keystore2)\n"
                        "    nop"
                    )
                    if km.group(2) == "I":
                        for j in range(i + 1, len(lines)):
                            s = lines[j].strip()
                            if not s or s.startswith("."):
                                continue
                            r = re.match(r"move-result ([vp]\d+)$", s)
                            if r:
                                lines[j] = f"    const/4 {r.group(1)}, 0x0"
                            elif s.startswith("move-result"):
                                sys.exit(f"{rel}: unexpected {s!r} after dropped keystore call")
                            break
                    key = f"AndroidKeyStoreMaintenance.{km.group(1)}"
                    counts[key] = counts.get(key, 0) + 1
                    dirty = True

            if rel.endswith(preparer_suffix):
                text_all = "\n".join(lines)
                if "# OneOS: never destroy user data from the container." not in text_all:
                    idx = [i for i, l in enumerate(lines) if DESTROY_LI.match(l)]
                    if len(idx) != 1:
                        sys.exit("UserDataPreparer.destroyUserDataLI not found once")
                    j = idx[0] + 1
                    while lines[j].strip() == "" or lines[j].lstrip().startswith((".locals", ".param")):
                        j += 1
                    lines[j:j] = [
                        "",
                        "    # OneOS: never destroy user data from the container.",
                        "    return-void",
                        "",
                    ]
                # Replace HONOR's reboot/report fail OR AOSP wipe prompt with Slog.w
                fail_replaced = 0
                for i, line in enumerate(lines):
                    hm = HONOR_PREPARE_FAIL.match(line)
                    if hm:
                        ind, reg = hm.groups()
                        lines[i] = (
                            f'{ind}# OneOS: prevent MagicOS prepareUserData reboot loop\n'
                            f'{ind}const-string {reg}, "OneOS"\n\n'
                            f'{ind}const-string v7, "prepareUserData failed in container, skipping reboot/wipe"\n\n'
                            f'{ind}invoke-static {{{reg}, v7}}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I'
                        )
                        fail_replaced += 1
                        continue
                    wm = WIPE_CALL.match(line)
                    if wm:
                        ind, ctx, msg = wm.groups()
                        lines[i] = (
                            f'{ind}const-string {ctx}, "OneOS"\n\n'
                            f'{ind}invoke-static {{{ctx}, {msg}}}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I'
                        )
                        fail_replaced += 1
                if fail_replaced == 0 and "skipping reboot/wipe" not in text_all and 'const-string ' not in text_all:
                    sys.exit("UserDataPreparer: expected prepareUserData fail/wipe call, found 0")
                preparer_done = dirty = True

            if rel.endswith(os.sep + sms_suffix) or rel == sms_suffix:
                if "# OneOS: the staged user data has no encryption to unlock." not in "\n".join(lines):
                    idx = [i for i, l in enumerate(lines) if l == ".method public isCeStorageUnlocked(I)Z"]
                    if len(idx) != 1:
                        sys.exit("StorageManagerService.isCeStorageUnlocked not found once")
                    j = idx[0] + 1
                    while lines[j].strip() == "" or lines[j].lstrip().startswith((".locals", ".param")):
                        j += 1
                    lines[j:j] = [
                        "",
                        "    # OneOS: the staged user data has no encryption to unlock.",
                        "    const/4 v0, 0x1",
                        "",
                        "    return v0",
                        "",
                    ]
                    dirty = True
                sms_done = True

            if rel.endswith(os.sep + sss_suffix):
                if "# OneOS: no quota stats in the container" not in "\n".join(lines):
                    idx = [i for i, l in enumerate(lines)
                           if l == ".method public isQuotaSupported(Ljava/lang/String;Ljava/lang/String;)Z"]
                    if len(idx) != 1:
                        sys.exit("StorageStatsService.isQuotaSupported not found once")
                    j = idx[0] + 1
                    while lines[j].strip() == "" or lines[j].lstrip().startswith((".locals", ".param")):
                        j += 1
                    lines[j:j] = [
                        "",
                        "    # OneOS: no quota stats in the container: the host installd's quotas count One UI's",
                        "    # files, and the guest's freeCache is dropped, so getFreeBytes uses statfs only.",
                        "    const/4 v0, 0x0",
                        "",
                        "    return v0",
                        "",
                    ]
                    dirty = True
                quota_done = True

            if dirty:
                with open(path, "w") as f:
                    f.write("\n".join(lines))
                changed_dirs.add(top_dir(root, path))

    if not (preparer_done and quota_done and sms_done):
        sys.exit(f"storage_guards incomplete: preparer={preparer_done} quota={quota_done} sms={sms_done}")
    for req in ("IInstalld.destroyUserData", "IVold.destroyUserStorage",
                "IVold.prepareUserStorage", "AndroidKeyStoreMaintenance.clearNamespace"):
        if req not in counts:
            sys.exit(f"storage_guards: expected call {req} not found in services.jar")
    print(f"[storage_guards] dropped {sum(counts.values())} dangerous host binder calls "
          f"(dirs={sorted(changed_dirs)})")
    return changed_dirs


def _apex_methods(lines: list[str], path: str) -> dict[str, list[tuple[int, int, set[str]]]]:
    found: dict[str, list[tuple[int, int, set[str]]]] = {}
    for i, line in enumerate(lines):
        m = APEX_HEADER.match(line)
        if not m:
            continue
        end = next((k for k in range(i + 1, len(lines)) if lines[k] == ".end method"), None)
        if end is None:
            sys.exit(f"{path}: {m.group(2)} has no .end method")
        found.setdefault(m.group(2), []).append((i, end, set(m.group(1).split())))
    return found


def _param_regs(sig: str) -> int:
    params = sig[sig.index("(") + 1:sig.index(")")]
    n, i = 1, 0
    while i < len(params):
        if params[i] in "JD":
            n += 2
            i += 1
            continue
        while params[i] == "[":
            i += 1
        i = params.index(";", i) + 1 if params[i] == "L" else i + 1
        n += 1
    return n


def _method_entry(lines: list[str], head: int, end: int, path: str, sig: str) -> tuple[int, int, int]:
    j = head + 1
    loc = None
    while j < end:
        s = lines[j].strip()
        if s.startswith(".locals "):
            loc = j
        elif s.startswith(".registers "):
            sys.exit(f"{path}: {sig} uses .registers")
        elif s.startswith(".annotation"):
            while lines[j].strip() != ".end annotation":
                j += 1
        elif s and not s.startswith((".param", ".end param")):
            break
        j += 1
    m = re.match(r"^\s*\.locals (\d+)$", lines[loc]) if loc is not None else None
    if not m or j >= end:
        sys.exit(f"{path}: unexpected header in {sig}")
    return loc, int(m.group(1)), j


def _apex_early_return(sig: str) -> tuple[int, list[str]]:
    name = sig[:sig.index("(")]
    log = [
        '    const-string v0, "ApexManager"',
        "",
        f'    const-string v1, "OneOS: {name}() {"refused" if sig in APEX_THROW else "skipped"}: {APEX_WHY}"',
        "",
        "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
        "",
    ]
    head = [f"    # OneOS: apexd is the phone's (One UI's); {name}() never reaches it from the guest."]
    if sig == APEX_UNSUPPORTED:
        return 1, [
            "    # OneOS: no APEX sessions in the guest; apexd is the phone's (One UI's).",
            "    const/4 v0, 0x0",
            "",
            "    return v0",
            "",
        ]
    if sig in APEX_RETURN_VOID:
        return 2, head + log + ["    return-void", ""]
    if sig in APEX_RETURN_FALSE:
        return 2, head + log + ["    const/4 v0, 0x0", "", "    return v0", ""]
    if sig in APEX_RETURN_NEG1:
        return 2, head + log + ["    const/4 v0, -0x1", "", "    return v0", ""]
    return 3, head + log + [
        f"    new-instance v0, {PME}",
        "",
        f"    const/16 v1, {APEX_THROW[sig]}",
        "",
        f'    const-string v2, "OneOS: {APEX_WHY}"',
        "",
        f"    invoke-direct {{v0, v1, v2}}, {PME_INIT}",
        "",
        "    throw v0",
        "",
    ]


def apply_apex_guards(root: str) -> set[str]:
    classes: dict[str, list[str]] = {APEX_BASE: [], APEX_IMPL: []}
    foreign: list[str] = []
    for dirpath, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".smali"):
                continue
            path = os.path.join(dirpath, name)
            with open(path) as f:
                text = f.read()
            mcls = re.match(r"^\.class (?:[a-z-]+ )*(L\S+;)$", text.split("\n", 1)[0])
            cls = mcls.group(1) if mcls else None
            if cls in classes:
                classes[cls].append(path)
                if cls == APEX_IMPL:
                    continue
            if "ApexManager" in text and cls not in classes:
                sup = re.search(r"^\.super (\S+)$", text, re.M)
                if sup and sup.group(1) in (APEX_BASE, APEX_IMPL):
                    sys.exit(f"{path}: unexpected ApexManager subclass {cls}")
            if APEXD + "->" in text and not (cls or "").startswith("Landroid/apex/"):
                for am in APEX_ANY_CALL.finditer(text):
                    if am.group(1) not in APEX_READS:
                        foreign.append(f"{os.path.relpath(path, root)}: IApexService.{am.group(1)}")
    if foreign:
        sys.exit("state-changing apexd calls outside ApexManagerImpl:\n  " + "\n  ".join(foreign))

    base_path = classes[APEX_BASE][0]
    with open(base_path) as f:
        base = _apex_methods(f.read().split("\n"), base_path)
    for sig in APEX_TARGETS:
        found = base.get(sig, [])
        if len(found) != 1 or "abstract" not in found[0][2]:
            sys.exit(f"{base_path}: {sig} not declared abstract once")

    path = classes[APEX_IMPL][0]
    rel = os.path.relpath(path, root)
    with open(path) as f:
        lines = f.read().split("\n")
    if any("# OneOS: apexd is the phone's" in l for l in lines):
        print(f"[apex_guards] {rel}: already patched")
        return {top_dir(root, path)}
    impl = _apex_methods(lines, rel)
    sig_cur = None
    for line in lines:
        if line.startswith(".method "):
            hm = APEX_HEADER.match(line)
            sig_cur = hm.group(2) if hm else line
            continue
        if APEXD + "->" not in line:
            continue
        cm = APEX_CALL.match(line)
        if not cm:
            sys.exit(f"{rel}: {sig_cur}: unexpected apexd call {line!r}")
        if cm.group(1) not in APEX_READS and sig_cur not in APEX_TARGETS:
            sys.exit(f"{rel}: {sig_cur} calls unguarded IApexService.{cm.group(1)}")

    sites = []
    for sig in APEX_TARGETS:
        head, end, mods = impl[sig][0]
        if not mods <= APEX_CONCRETE:
            sys.exit(f"{rel}: {sig} unexpected modifiers {mods}")
        sites.append((head, end, sig))
    for head, end, sig in sorted(sites, reverse=True):
        loc, count, j = _method_entry(lines, head, end, rel, sig)
        need, code = _apex_early_return(sig)
        if count < need:
            if need + _param_regs(sig) > 16:
                sys.exit(f"{rel}: {sig}: register limit exceeded")
            lines[loc] = re.sub(r"\d+$", str(need), lines[loc])
        lines[j:j] = code
    with open(path, "w") as f:
        f.write("\n".join(lines))
    print(f"[apex_guards] {rel}: isApexSupported=false + {len(APEX_TARGETS) - 1} methods (incl. Hep) guarded")
    return {top_dir(root, path)}


def apply_app_id_offset(root: str) -> set[str]:
    suffix = os.path.join("com", "android", "server", "pm", "AppIdSettingMap.smali")
    cls = "Lcom/android/server/pm/AppIdSettingMap;"
    wal = "Lcom/android/server/utils/WatchedArrayList;"
    hits = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs
            if os.path.join(d, f).endswith(os.sep + suffix)]
    if len(hits) != 1:
        sys.exit(f"expected one AppIdSettingMap.smali, found {len(hits)}")
    path = hits[0]
    with open(path, encoding="utf-8") as source:
        text = source.read()

    pad_block = "\n".join([
        "    # OneOS: keystore2 is One UI's and keys live under the app's uid; One UI's apps",
        "    # hold 10000 and up, so the guest's new app ids start at 15000 (index 5000).",
        f"    iget v0, p0, {cls}->mFirstAvailableAppId:I",
        "",
        "    const/16 v1, 0x3a98",
        "",
        "    if-ge v0, v1, :oneos_appid_first_ok",
        "",
        f"    iput v1, p0, {cls}->mFirstAvailableAppId:I",
        "",
        "    :oneos_appid_first_ok",
        f"    iget-object v0, p0, {cls}->mNonSystemSettings:{wal}",
        "",
        f"    invoke-virtual {{v0}}, {wal}->size()I",
        "",
        "    move-result v1",
        "",
        "    add-int/lit16 v1, v1, -0x1388",
        "",
        "    if-gez v1, :oneos_appid_padded",
        "",
        '    const-string v0, "PackageManager"',
        "",
        '    const-string v1, "OneOS: new app ids start at 15000, above One UI\'s apps (shared keystore2)"',
        "",
        "    invoke-static {v0, v1}, Landroid/util/Slog;->i(Ljava/lang/String;Ljava/lang/String;)I",
        "",
        "    :oneos_appid_pad",
        f"    iget-object v0, p0, {cls}->mNonSystemSettings:{wal}",
        "",
        f"    invoke-virtual {{v0}}, {wal}->size()I",
        "",
        "    move-result v1",
        "",
        "    add-int/lit16 v1, v1, -0x1388",
        "",
        "    if-gez v1, :oneos_appid_padded",
        "",
        "    const/4 v1, 0x0",
        "",
        f"    invoke-virtual {{v0, v1}}, {wal}->add(Ljava/lang/Object;)Z",
        "",
        "    goto :oneos_appid_pad",
        "",
        "    :oneos_appid_padded",
    ])

    changed = False
    # Match the label definition, not a branch operand using the same label.
    anchor = "    :oneos_ksu_mgr_done\n"
    placement = anchor + pad_block + "\n"
    if placement not in text:
        if text.count(anchor) != 1:
            sys.exit("AppIdSettingMap.smali: expected one KernelSU guard exit label")
        if "oneos_appid_first_ok" in text:
            # Repair the previous patch in an already decoded build tree.
            if text.count(pad_block) != 1:
                sys.exit("AppIdSettingMap.smali: existing app-ID pad block did not match")
            text = text.replace(pad_block + "\n", "", 1)
        text = text.replace(anchor, placement, 1)
        changed = True

    reserve_target = (
        "    invoke-virtual {v0, p1}, Lcom/android/server/pm/HnReserveUidsHelper;"
        "->getReservedUidForPackage(Ljava/lang/Object;)I\n\n"
        "    move-result v0\n\n"
        "    const/4 v1, -0x1\n\n"
        "    if-eq v0, v1, :cond_0"
    )
    reserve_repl = (
        "    invoke-virtual {v0, p1}, Lcom/android/server/pm/HnReserveUidsHelper;"
        "->getReservedUidForPackage(Ljava/lang/Object;)I\n\n"
        "    move-result v0\n\n"
        "    # OneOS: ignore reserved HONOR UIDs below 15000 (One UI uid overlap)\n"
        "    const/16 v1, 0x3a98\n\n"
        "    if-lt v0, v1, :cond_0"
    )
    if "ignore reserved HONOR UIDs below 15000" not in text:
        if reserve_target not in text:
            sys.exit("AppIdSettingMap.smali: HnReserveUidsHelper branch mismatch")
        text = text.replace(reserve_target, reserve_repl, 1)
        changed = True

    retry_target = (
        "    :cond_0\n"
        "    const/4 v1, 0x0\n\n"
        "    move v4, v1\n\n"
        "    :goto_0\n"
        "    if-ge v4, v0, :cond_2\n\n"
        "    .line 189\n"
        "    iget-object v5, p0, Lcom/android/server/pm/AppIdSettingMap;->mNonSystemSettings:"
    )
    retry_repl = (
        "    :cond_0\n"
        "    # OneOS: retryNewUserIdLPw rescan starts at index 5000 (uid 15000)\n"
        "    const/16 v1, 0x1388\n\n"
        "    move v4, v1\n\n"
        "    :goto_0\n"
        "    if-ge v4, v0, :cond_2\n\n"
        "    .line 189\n"
        "    iget-object v5, p0, Lcom/android/server/pm/AppIdSettingMap;->mNonSystemSettings:"
    )
    if "retryNewUserIdLPw rescan starts at index 5000" not in text:
        if retry_target not in text:
            sys.exit("AppIdSettingMap.smali: retryNewUserIdLPw anchor mismatch")
        text = text.replace(retry_target, retry_repl, 1)
        changed = True

    if changed:
        with open(path, "w") as f:
            f.write(text)
    print(f"[app_id_offset] {os.path.relpath(path, root)}: >=15000 enforced (incl. HnReserveUidsHelper + retryNewUserIdLPw)")
    return {top_dir(root, path)}


def apply_display_mode_specs(root: str) -> set[str]:
    suffix = os.path.join("com", "android", "server", "display", "LocalDisplayAdapter.smali")
    hits = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs
            if os.path.join(d, f).endswith(os.sep + suffix)]
    if len(hits) != 1:
        sys.exit(f"expected one LocalDisplayAdapter.smali, found {len(hits)}")
    path = hits[0]
    text = open(path).read()
    ds = "Landroid/view/SurfaceControl$DesiredDisplayModeSpecs;"
    rs = "Landroid/view/SurfaceControl$RefreshRateRanges;"
    rr = "Landroid/view/SurfaceControl$RefreshRateRange;"

    if "desired display mode specs from SurfaceFlinger are null, using the active mode" in text:
        print(f"[display_mode_specs] {os.path.relpath(path, root)}: already patched")
        return {top_dir(root, path)}

    target = (
        "    invoke-virtual {v6, v0}, Lcom/android/server/display/LocalDisplayAdapter$SurfaceControlProxy;"
        f"->getDesiredDisplayModeSpecs(Landroid/os/IBinder;){ds}\n\n"
        "    move-result-object v7\n\n"
        "    if-nez v7, :cond_6\n\n"
        "    .line 224\n"
        '    const-string v0, "Desired display mode specs from SurfaceFlinger are null"\n\n'
        "    invoke-static {v9, v0}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I\n\n"
        "    return-void"
    )
    if target not in text:
        sys.exit("LocalDisplayAdapter.smali: expected MagicOS getDesiredDisplayModeSpecs sequence not found")

    ranges_code = []
    for ranges in ("primaryRanges", "appRequestRanges"):
        for kind in ("physical", "render"):
            ranges_code.append(
                f"    iget-object v1, v7, {ds}->{ranges}:{rs}\n\n"
                f"    iget-object v1, v1, {rs}->{kind}:{rr}\n\n"
                f"    iput v6, v1, {rr}->max:F\n"
            )
    repl = (
        "    invoke-virtual {v6, v0}, Lcom/android/server/display/LocalDisplayAdapter$SurfaceControlProxy;"
        f"->getDesiredDisplayModeSpecs(Landroid/os/IBinder;){ds}\n\n"
        "    move-result-object v7\n\n"
        "    if-nez v7, :cond_6\n\n"
        "    # OneOS: fall back to active display mode with unrestricted ranges on Samsung SurfaceFlinger\n"
        '    const-string v1, "OneOS: desired display mode specs from SurfaceFlinger are null, using the active mode"\n\n'
        "    invoke-static {v9, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I\n\n"
        f"    new-instance v7, {ds}\n\n"
        f"    invoke-direct {{v7}}, {ds}-><init>()V\n\n"
        f"    iput-object v0, v7, {ds}->displayToken:Landroid/os/IBinder;\n\n"
        "    iget v1, v10, Landroid/view/SurfaceControl$DynamicDisplayInfo;->activeDisplayModeId:I\n\n"
        f"    iput v1, v7, {ds}->defaultMode:I\n\n"
        "    const v6, 0x7f800000    # +Infinity\n\n"
        + "\n".join(ranges_code).rstrip()
    )
    text = text.replace(target, repl, 1)
    with open(path, "w") as f:
        f.write(text)
    print(f"[display_mode_specs] {os.path.relpath(path, root)}: patched MagicOS fallback")
    return {top_dir(root, path)}


def apply_secims_ready_framework(root: str) -> set[str]:
    """Adapt OneOS guest_secims_ready.py for MagicOS IImsCallSession$Stub (return in v1)."""
    suffix = os.path.join("com", "android", "ims", "internal", "IImsCallSession$Stub.smali")
    stub = "Lcom/android/ims/internal/IImsCallSession$Stub;"
    mark = "oneos_secims_ready"
    hits = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs
            if os.path.join(d, f).endswith(os.sep + suffix)]
    if len(hits) != 1:
        sys.exit(f"expected one {suffix}, found {len(hits)}")
    path = hits[0]
    text = open(path, encoding="utf-8").read()
    if mark in text:
        print(f"[secims_ready] {os.path.relpath(path, root)}: already patched")
        return {top_dir(root, path)}

    ms = list(re.finditer(
        r"^\.method ([^\n]*) onTransact\(ILandroid/os/Parcel;Landroid/os/Parcel;I\)Z\n(.*?)^\.end method\n",
        text, re.M | re.S,
    ))
    if len(ms) != 1:
        sys.exit(f"onTransact found {len(ms)} times in {path}")
    m = ms[0]
    body = m.group(2)
    loc = re.search(r"^\s*\.locals (\d+)$", body, re.M)
    if not loc:
        sys.exit(f"onTransact missing .locals in {path}")
    nloc = int(loc.group(1))
    call = re.compile(
        r"^(\s*)invoke-virtual \{p0, (\w+)\}, " + re.escape(stub)
        + r"->setListener\(Landroid/telephony/ims/aidl/IImsCallSessionListener;\)V\n"
        r"((?:\s*\.line \d+\n|\s*\n)*)"
        r"(\s*invoke-virtual \{(\w+)\}, Landroid/os/Parcel;->writeNoException\(\)V\n"
        r"(?:\s*\.line \d+\n|\s*\n)*\s*goto(?:/16|/32)? :(\w+)\n)",
        re.M,
    )
    matches = list(call.finditer(body))
    if len(matches) != 1:
        sys.exit(f"setListener + writeNoException found {len(matches)} times in {path}")
    c = matches[0]
    ret = re.search(r"^\s*:" + re.escape(c.group(6)) + r"\n(?:\s*\.line \d+\n|\s*\n)*\s*return (\w+)\n", body, re.M)
    if not ret:
        sys.exit(f"return label :{c.group(6)} not found in {path}")
    ret_reg = ret.group(1)
    reply_reg = c.group(5)
    # Pick 3 scratch locals (v2..v4 if nloc >= 5 and free, else allocate beyond existing locals)
    candidates = [f"v{i}" for i in range(nloc) if f"v{i}" not in (ret_reg, reply_reg, "v0")]
    if len(candidates) >= 3:
        r1, r2, r3 = candidates[0], candidates[1], candidates[2]
        body_upd = body
    else:
        if nloc + 3 + 5 > 16:
            sys.exit(f"no register room in onTransact (.locals {nloc})")
        r1, r2, r3 = f"v{nloc}", f"v{nloc + 1}", f"v{nloc + 2}"
        body_upd = body[:loc.start()] + loc.group(0).replace(f".locals {nloc}", f".locals {nloc + 3}") + body[loc.end():]
        c = call.search(body_upd)
    ind = c.group(1)
    hook = (
        f"{ind}# OneOS (secims_ready MagicOS): notify Samsung IMS telephony is ready for callbacks\n"
        f"{ind}:{mark}_start\n"
        f"{ind}invoke-virtual {{p0}}, Ljava/lang/Object;->getClass()Ljava/lang/Class;\n"
        f"{ind}move-result-object {r1}\n"
        f'{ind}const-string {r2}, "notifyReadyToHandleImsCallbacks"\n'
        f"{ind}const/4 {r3}, 0x0\n"
        f"{ind}new-array {r3}, {r3}, [Ljava/lang/Class;\n"
        f"{ind}invoke-virtual {{{r1}, {r2}, {r3}}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;\n"
        f"{ind}move-result-object {r1}\n"
        f"{ind}const/4 {r3}, 0x0\n"
        f"{ind}new-array {r3}, {r3}, [Ljava/lang/Object;\n"
        f"{ind}invoke-virtual {{{r1}, p0, {r3}}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;\n"
        f"{ind}:{mark}_end\n"
        f"{ind}.catch Ljava/lang/Throwable; {{:{mark}_start .. :{mark}_end}} :{mark}_after\n"
        f"{ind}:{mark}_after\n"
    )
    pos = c.start(4)
    body_new = body_upd[:pos] + hook + body_upd[pos:]
    text_new = text[:m.start(2)] + body_new + text[m.end(2):]
    with open(path, "w", encoding="utf-8") as f:
        f.write(text_new)
    print(f"[secims_ready] {os.path.relpath(path, root)}: patched using scratch ({r1},{r2},{r3}), keeping {ret_reg}")
    return {top_dir(root, path)}


def apply_optional_honor_factory_hal(root: str) -> set[str]:
    interface = "vendor/honor/hardware/hwfactoryinterface/V1_1/IHwFactoryInterface"
    hits = [path for path in Path(root).rglob("IHwFactoryInterface.smali")
            if path.as_posix().endswith(f"/{interface}.smali")]
    if len(hits) != 1:
        sys.exit(f"Expected one HONOR V1_1 factory HAL interface, found {len(hits)}")
    path = hits[0]
    text = path.read_text()
    signature = f".method public static getService(Ljava/lang/String;)L{interface};"
    start = text.index(signature)
    end = text.index(".end method", start)
    method = text[start:end]
    if ":oneos_factory_missing" not in method:
        lookup = (
            "    invoke-static {v0, p0}, Landroid/os/HwBinder;->getService"
            "(Ljava/lang/String;Ljava/lang/String;)Landroid/os/IHwBinder;\n\n"
            "    move-result-object p0"
        )
        if method.count(lookup) != 1:
            sys.exit("Unexpected HONOR factory HAL service lookup")
        method = method.replace(
            lookup,
            "    :oneos_factory_try_start\n"
            + lookup
            + "\n    :oneos_factory_try_end\n"
            "    .catch Ljava/util/NoSuchElementException; "
            "{:oneos_factory_try_start .. :oneos_factory_try_end} :oneos_factory_missing",
        )
        # The preload workers already handle a null service.
        method += (
            "\n    :oneos_factory_missing\n"
            "    move-exception v0\n"
            "    const/4 v0, 0x0\n"
            "    return-object v0\n"
        )
        path.write_text(text[:start] + method + text[end:])
    return {top_dir(root, str(path))}


def apply_samsung_apex_proxy(root: str) -> set[str]:
    path = Path(root) / "smali/android/apex/IApexService$Stub$Proxy.smali"
    text = path.read_text()
    # Read-only transaction IDs from the S23 FE host's IApexService stub.
    reads = {
        "getActivePackages": ("v3", 0x8, 0x7),
        "getAllPackages": ("v3", 0x9, 0x8),
        "getSessions": ("v3", 0x5, 0x4),
        "getStagedSessionInfo": ("v3", 0x6, 0x5),
        "getStagedApexInfos": ("v4", 0x7, 0x6),
        "calculateSizeForCompressedApex": ("v4", 0x18, 0x15),
    }
    seen = set()

    def patch(match):
        method = match[0]
        name = match[1]
        if name == "getInstalledHepInfo":
            return (method.splitlines()[0] + "\n    .locals 1\n"
                    "    const/4 v0, 0x0\n"
                    "    new-array v0, v0, [Landroid/apex/HepInfo;\n"
                    "    return-object v0\n.end method")
        if name in reads:
            seen.add(name)
            if "# OneOS: Samsung read-only transaction" in method:
                return method
            reg, donor, samsung = reads[name]
            code = rf"^    (const/4|const/16) {reg}, 0x{donor:x}$"
            if len(re.findall(code, method, re.M)) != 1:
                sys.exit(f"Unexpected donor transaction for IApexService.{name}")
            return re.sub(code, rf"    # OneOS: Samsung read-only transaction\n"
                          rf"    \1 {reg}, 0x{samsung:x}", method, count=1, flags=re.M)
        if "Landroid/os/IBinder;->transact(" not in method:
            return method
        # A donor ID may select a different host operation. Only the audited
        # read-only calls above may cross into Samsung's apexd.
        return (method.splitlines()[0] + "\n    .locals 2\n"
                "    new-instance v0, Ljava/lang/UnsupportedOperationException;\n"
                '    const-string v1, "Guest APEX service is read-only"\n'
                "    invoke-direct {v0, v1}, Ljava/lang/UnsupportedOperationException;"
                "-><init>(Ljava/lang/String;)V\n"
                "    throw v0\n.end method")

    result = re.sub(r"^\.method (?:[^\n ]+ )*(\w+)\([^\n]+\n.*?^\.end method",
                    patch, text, flags=re.M | re.S)
    if seen != reads.keys() or result.count("Landroid/os/IBinder;->transact(") != len(reads):
        sys.exit("Unexpected IApexService proxy method inventory")
    path.write_text(result)
    return {"smali"}


def apply_samsung_camera_metadata_proxy(root: str) -> set[str]:
    path = Path(root) / "smali_classes2/android/hardware/ICameraService$Stub$Proxy.smali"
    text = path.read_text()
    write = "    invoke-virtual {v0, v2}, Landroid/os/Parcel;->writeInt(I)V"
    # The checked Samsung host expects a non-null CameraCompatibilityInfo
    # at the same position as the donor's integer rotation override.
    parcel = "\n".join([
        "    # OneOS: Samsung camera compatibility defaults",
        "    const/4 v2, 0x1", write,
        "    const/4 v2, -0x1", write,
        "    const/4 v2, 0x0", write, write,
        "    const/4 v2, -0x1", write,
        "    const/4 v2, 0x1", write,
    ])
    for signature, register in (
        ("getCameraCharacteristics(Ljava/lang/String;II", "p3"),
        ("connectDevice(Landroid/hardware/camera2/ICameraDeviceCallbacks;", "p5"),
    ):
        start = text.index(f".method public blacklist {signature}")
        end = text.index(".end method", start)
        method = text[start:end]
        if "# OneOS: Samsung camera compatibility defaults" in method:
            continue
        write_rotation = f"    invoke-virtual {{v0, {register}}}, Landroid/os/Parcel;->writeInt(I)V"
        if method.count(write_rotation) != 1:
            sys.exit(f"Unexpected camera parcel layout for {signature}")
        text = text[:start] + method.replace(write_rotation, parcel) + text[end:]
    path.write_text(text)
    return {"smali_classes2"}


def apply_optional_battery_light(root: str) -> set[str]:
    path = Path(root) / "smali/com/android/server/BatteryService.smali"
    text = path.read_text()
    call = "    invoke-virtual {v0}, Lcom/android/server/BatteryService;->updateLight()V"
    replacement = ("    invoke-static {v0}, Lcom/android/server/BatteryService;"
                   "->oneosUpdateBatteryLight(Lcom/android/server/BatteryService;)V")
    if replacement not in text:
        if text.count(call) != 1:
            sys.exit("Unexpected battery indicator update call")
        guard = """
.method private static oneosUpdateBatteryLight(Lcom/android/server/BatteryService;)V
    .locals 2

    const-class v0, Lcom/android/server/lights/LightsManager;
    invoke-static {v0}, Lcom/android/server/LocalServices;->getService(Ljava/lang/Class;)Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Lcom/android/server/lights/LightsManager;
    if-eqz v0, :oneos_no_battery_light

    const/4 v1, 0x3
    invoke-virtual {v0, v1}, Lcom/android/server/lights/LightsManager;->getLight(I)Lcom/android/server/lights/LogicalLight;
    move-result-object v0
    if-eqz v0, :oneos_no_battery_light

    invoke-virtual {p0}, Lcom/android/server/BatteryService;->updateLight()V

    :oneos_no_battery_light
    return-void
.end method
"""
        path.write_text(text.replace(call, replacement, 1) + guard)
    return {"smali"}


def apply_samsung_camera_appops_transaction(root: str) -> set[str]:
    path = Path(root) / "smali_classes5/com/android/internal/app/IAppOpsService$Stub.smali"
    text = path.read_text()
    if (
        "TRANSACTION_checkOperationForDevice:I = 0x37" not in text
        or "TRANSACTION_noteProxyOperation:I = 0xc" not in text
    ):
        sys.exit("Unexpected MagicOS IAppOpsService transaction numbers")
    start = text.index(".method public whitelist onTransact(")
    end = text.index(".end method", start)
    method = text[start:end]
    anchor = "    move/from16 v13, p1\n"
    dispatch = """
    # Samsung cameraserver (AID_CAMERASERVER) uses 0xc for this read.
    # The original guest transaction still performs its normal checks.
    const/16 v1, 0xc
    if-ne v13, v1, :magicos_appops_normal_dispatch
    invoke-static {}, Landroid/os/Binder;->getCallingUid()I
    move-result v1
    const/16 v2, 0x417
    if-ne v1, v2, :magicos_appops_normal_dispatch
    const/16 v13, 0x37
    :magicos_appops_normal_dispatch
"""
    if dispatch not in method:
        if method.count(anchor) != 1:
            sys.exit("Unexpected MagicOS IAppOpsService dispatcher")
        method = method.replace(anchor, anchor + dispatch, 1)
        path.write_text(text[:start] + method + text[end:])
    return {"smali_classes5"}


def apply_mobile_carrier_key_fallback(root: str) -> set[str]:
    path = Path(root) / "smali_classes6/hihonor/cust/HwCfgFilePolicy.smali"
    text = path.read_text()
    start = text.index(".method public static whitelist getOpKey(I)Ljava/lang/String;")
    end = text.index(".end method", start)
    method = text[start:end]
    fallback = """    # A loaded SIM on Samsung provides its PLMN even without a HONOR opkey.
    :magicos_carrier_key
    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z
    move-result v1
    if-eqz v1, :magicos_carrier_key_return

    invoke-static {}, Landroid/app/ActivityThread;->currentPackageName()Ljava/lang/String;
    move-result-object v1
    const-string v0, "com.android.phone"
    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v1
    const/4 v0, 0x0
    if-eqz v1, :magicos_carrier_key_return

    invoke-static {}, Landroid/telephony/TelephonyManager;->getDefault()Landroid/telephony/TelephonyManager;
    move-result-object v1
    if-eqz v1, :magicos_carrier_key_return

    invoke-virtual {v1, p0}, Landroid/telephony/TelephonyManager;->getSimOperatorNumericForPhone(I)Ljava/lang/String;
    move-result-object v0
    if-eqz v0, :magicos_carrier_key_return

    const-string v1, "[0-9]{5,6}"
    invoke-virtual {v0, v1}, Ljava/lang/String;->matches(Ljava/lang/String;)Z
    move-result v1
    if-nez v1, :magicos_carrier_key_return
    const/4 v0, 0x0

    :magicos_carrier_key_return
    return-object v0
"""
    if fallback not in method:
        if method.count("    return-object v0\n") != 2:
            sys.exit("Unexpected HONOR operator key returns")
        method = method.replace("    return-object v0\n", "    goto :magicos_carrier_key\n", 1)
        index = method.rindex("    return-object v0\n")
        method = method[:index] + fallback + method[index + len("    return-object v0\n"):]
        path.write_text(text[:start] + method + text[end:])
    return {"smali_classes6"}


def apply_samsung_current_user_alias(root: str) -> set[str]:
    path = Path(root) / "smali_classes3/android/os/UserHandle.smali"
    text = path.read_text()
    field = ".field public static final whitelist SEM_CURRENT:Landroid/os/UserHandle;"
    if field not in text:
        current = ".field public static final whitelist CURRENT:Landroid/os/UserHandle;"
        assign = "    sput-object v0, Landroid/os/UserHandle;->CURRENT:Landroid/os/UserHandle;"
        if text.count(current) != 1 or text.count(assign) != 1:
            sys.exit("Unexpected MagicOS UserHandle.CURRENT definition")
        text = text.replace(current, current + "\n\n" + field, 1)
        text = text.replace(
            assign, assign + "\n\n    sput-object v0, Landroid/os/UserHandle;->SEM_CURRENT:Landroid/os/UserHandle;", 1,
        )
        path.write_text(text)
    return {"smali_classes3"}


def apply_samsung_nr_mode_fallback(root: str) -> set[str]:
    path = Path(root) / "smali_classes4/android/telephony/TelephonyManager.smali"
    text = path.read_text()
    header = ".method public greylist semGetNrMode()I"
    if header not in text:
        if " semGetNrMode()I" in text:
            sys.exit("Unexpected Samsung NR mode accessor")
        # Match Samsung's failure result when its ISemTelephony API is absent.
        text += "\n" + header + """
    .locals 1

    const/4 v0, -0x1
    return v0
.end method
"""
        path.write_text(text)
    return {"smali_classes4"}


def apply_samsung_barring_info_accessor(root: str) -> set[str]:
    path = Path(root) / "smali_classes4/android/telephony/BarringInfo.smali"
    text = path.read_text()
    field = ".field private blacklist mCellIdentity:Landroid/telephony/CellIdentity;"
    header = ".method public blacklist getCellIdentity()Landroid/telephony/CellIdentity;"
    if text.count(field) != 1:
        sys.exit("Unexpected BarringInfo cell identity field")
    if header not in text:
        path.write_text(text.rstrip() + "\n\n" + header + """
    .locals 0
    .annotation runtime Landroid/annotation/SystemApi;
    .end annotation

    iget-object p0, p0, Landroid/telephony/BarringInfo;->mCellIdentity:Landroid/telephony/CellIdentity;
    return-object p0
.end method
""")
    return {"smali_classes4"}


def apply_launcher_text_size_fallback(root: str) -> set[str]:
    path = Path(root) / "smali_classes4/android/widget/TextView.smali"
    text = path.read_text()
    header = ".method public whitelist setAutoSizeTextTypeUniformWithConfiguration(IIII)V"
    start = text.index(header)
    end = text.index(".end method", start)
    method = text[start:end]
    anchor = "    invoke-virtual {p0}, Landroid/widget/TextView;->getResources()Landroid/content/res/Resources;"
    guard = """    # The HONOR launcher can compute a zero minimum for its icon labels.
    # Use the positive maximum as a fixed text size for that caller.
    if-gtz p1, :magicos_normal_auto_size
    if-lez p2, :magicos_normal_auto_size
    if-nez p4, :magicos_normal_auto_size

    invoke-static {}, Landroid/app/ActivityThread;->currentPackageName()Ljava/lang/String;
    move-result-object v0
    const-string v1, "com.hihonor.android.launcher"
    invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    if-eqz v0, :magicos_normal_auto_size

    int-to-float v0, p2
    invoke-virtual {p0, p4, v0}, Landroid/widget/TextView;->setTextSize(IF)V
    return-void

    :magicos_normal_auto_size
"""
    if guard not in method:
        if method.count(anchor) != 1:
            sys.exit("Unexpected TextView autosize resource lookup")
        method = method.replace(anchor, guard + anchor, 1)
        path.write_text(text[:start] + method + text[end:])
    return {"smali_classes4"}


def apply_optional_install_factory_hal(root: str) -> set[str]:
    path = Path(root) / "smali_classes2/com/android/server/pm/HwAdbManager.smali"
    text = path.read_text()
    start = text.index(".method private static isSafeInstallByHidl(I)Z")
    end = text.index(".end method", start)
    method = text[start:end]
    anchor = "    .catch Landroid/os/RemoteException; {:try_start_0 .. :try_end_0} :catch_0\n"
    fallback = (
        "    .catch Ljava/util/NoSuchElementException; "
        "{:try_start_0 .. :try_end_0} :magicos_missing_factory_hal\n"
    )
    if fallback not in method:
        if method.count(anchor) != 1:
            sys.exit("Unexpected HONOR ADB factory HAL exception handler")
        method = method.replace(anchor, anchor + fallback, 1)
        method += "    :magicos_missing_factory_hal\n    move-exception p0\n    return v1\n"
        path.write_text(text[:start] + method + text[end:])
    return {"smali_classes2"}


def apply_optional_honor_netd(root: str) -> set[str]:
    path = Path(root) / "smali/com/android/internal/net/IOemNetd$Stub$Proxy.smali"
    text = path.read_text()
    # These HONOR-only requests have no Samsung netd equivalent. A false
    # result lets callers leave the network optimization features disabled.
    for method in ("HnIsSupportTcLimitAndSyncPidInfo", "pgNetFilterSetRule"):
        header = f".method public {method}(I[I[I)Z"
        if text.count(header) != 1:
            sys.exit(f"Unexpected HONOR OEM netd method {method}")
        start = text.index(header) + len(header)
        end = text.index(".end method", start)
        text = text[:start] + "\n    .locals 1\n\n    const/4 v0, 0x0\n    return v0\n" + text[end:]
    path.write_text(text)
    path = Path(root) / "smali/com/android/server/net/HwNetworkManagementService.smali"
    text = path.read_text()
    header = ".method private setChrReportUid(II)V"
    if text.count(header) != 1:
        sys.exit("Unexpected HONOR CHR reporting method")
    start = text.index(header) + len(header)
    end = text.index(".end method", start)
    method = text[start:end]
    replacement = """
    .locals 2

    # Keep the local diagnostics mapping and omit the incompatible OEM netd call.
    if-ltz p1, :done
    const/16 v0, 0xa
    if-ge p1, v0, :done
    if-lez p2, :done

    iget-object v1, p0, Lcom/android/server/net/HwNetworkManagementService;->mChrAppUidArray:[I
    aput p2, v1, p1

    :done
    return-void
"""
    if method != replacement:
        anchor = "Lcom/android/internal/net/IOemNetd;->setChrAppUid(II)V"
        if method.count(anchor) != 1:
            sys.exit("Unexpected HONOR OEM netd CHR transaction")
        path.write_text(text[:start] + replacement + text[end:])
    return {"smali"}


def apply_samsung_volte_default(root: str) -> set[str]:
    path = Path(root) / "smali/com/android/ims/HwImsManagerInner.smali"
    text = path.read_text()
    start = text.index(".method public static blacklist isEnhanced4gLteModeSettingEnabledByUser")
    end = text.index(".end method", start)
    method = text[start:end]
    # HONOR's non-dynamic branch defaults an unset user preference to off.
    # Use the active SIM's standard default when the carrier supports VoLTE.
    old = "    invoke-static {v4, v3, v1}, Landroid/provider/Settings$System;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I"
    new = """    const-string v6, "carrier_volte_available_bool"
    invoke-static {p0, v6, v2}, Lcom/android/ims/HwImsManagerInner;->getBooleanCarrierConfig(Landroid/content/Context;Ljava/lang/String;I)Z
    move-result v6
    if-eqz v6, :magicos_volte_default_ready

    const-string v6, "enhanced_4g_lte_on_by_default_bool"
    invoke-static {p0, v6, v2}, Lcom/android/ims/HwImsManagerInner;->getBooleanCarrierConfig(Landroid/content/Context;Ljava/lang/String;I)Z
    move-result v6

    :magicos_volte_default_ready
    invoke-static {v4, v3, v6}, Landroid/provider/Settings$System;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I"""
    if new not in method:
        if method.count(old) != 1:
            sys.exit("Unexpected HONOR VoLTE user preference lookup")
        path.write_text(text[:start] + method.replace(old, new, 1) + text[end:])
    return {"smali"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("smali_root", help="Apktool decoded services.jar (or --framework framework.jar) directory")
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--services-magic", action="store_true", help="Patch HONOR OEM netd proxy in services-magic.jar")
    modes.add_argument("--framework-magic", action="store_true", help="Patch HONOR VoLTE defaults in framework-magic.jar")
    modes.add_argument("--framework", action="store_true", help="Patch framework.jar smali (secims_ready) instead of services.jar")
    args = ap.parse_args()
    root = os.path.abspath(args.smali_root)
    dirs = set()
    if args.services_magic:
        dirs |= apply_optional_honor_netd(root)
    elif args.framework_magic:
        dirs |= apply_samsung_volte_default(root)
    elif args.framework:
        dirs |= apply_secims_ready_framework(root)
        dirs |= apply_samsung_apex_proxy(root)
        dirs |= apply_samsung_camera_metadata_proxy(root)
        dirs |= apply_launcher_text_size_fallback(root)
        dirs |= apply_samsung_barring_info_accessor(root)
        dirs |= apply_samsung_nr_mode_fallback(root)
        dirs |= apply_samsung_current_user_alias(root)
        dirs |= apply_samsung_camera_appops_transaction(root)
        dirs |= apply_mobile_carrier_key_fallback(root)
    else:
        dirs |= apply_storage_guards(root)
        dirs |= apply_apex_guards(root)
        dirs |= apply_app_id_offset(root)
        dirs |= apply_display_mode_specs(root)
        dirs |= apply_optional_honor_factory_hal(root)
        dirs |= apply_optional_battery_light(root)
        dirs |= apply_optional_install_factory_hal(root)
    print("CHANGED_SMALI_DIRS=" + " ".join(sorted(dirs)))


if __name__ == "__main__":
    main()
