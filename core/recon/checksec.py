"""checksec-style protection facts from rizin's normalized info dict + imports.

All deterministic facts. FORTIFY is reported from rizin's ``fortify_source`` when present
and corroborated by ``*_chk`` imports; the canary fact is corroborated by the
``__stack_chk_fail`` import. Evidence strings record how each was derived.
"""

from __future__ import annotations

from .models import Import, Protections


def _norm_relro(value) -> str | None:
    if value is None:
        return None
    v = str(value).lower()
    if v in ("full", "partial"):
        return v
    if v in ("no", "none", ""):
        return "none"
    return v


def build_protections(info_bin: dict, imports: list[Import]) -> Protections:
    import_names = {i.name for i in imports}

    # NX / PIE / RELRO straight from rizin facts (pie key; older builds used pic).
    nx = info_bin.get("nx")
    pie = info_bin.get("pie")
    if pie is None:
        pie = info_bin.get("pic")
    relro = _norm_relro(info_bin.get("relro"))

    # Canary: rizin flag, corroborated by the __stack_chk_fail import.
    canary = info_bin.get("canary")
    canary_evidence = None
    if "__stack_chk_fail" in import_names:
        canary_evidence = "import __stack_chk_fail present"
        if canary is None:
            canary = True
    elif canary is not None:
        canary_evidence = f"rizin canary flag = {canary}"

    # FORTIFY: rizin flag, corroborated/derived from *_chk imports.
    chk_imports = sorted(
        i for i in import_names if i.endswith("_chk") and i != "__stack_chk_fail"
    )
    fortify = info_bin.get("fortify_source")
    fortify_evidence = None
    if chk_imports:
        fortify = True
        fortify_evidence = "fortified imports: " + ", ".join(chk_imports)
    elif fortify is not None:
        fortify_evidence = f"rizin fortify_source flag = {fortify}"

    rpath = info_bin.get("rpath")
    if rpath in (None, "NONE", ""):
        rpath = None

    return Protections(
        nx=nx,
        pie=pie,
        relro=relro,
        canary=canary,
        fortify=fortify,
        rpath=rpath,
        canary_evidence=canary_evidence,
        fortify_evidence=fortify_evidence,
    )
