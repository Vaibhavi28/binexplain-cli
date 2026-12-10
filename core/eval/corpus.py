"""Labeled evaluation corpus.

Each :class:`Challenge` is a small C program plus the gcc flags that give it a known
exploitation shape. The ``label`` is the GROUND TRUTH — decided here, by how the
program is written and linked, *independently* of what the classifier later says
(CLAUDE.md Phase 2 rule). The harness compiles these and scores the classifier against
the labels; the labels never come from the classifier.

Construction notes that keep ground truth honest:

* ``gets`` is gone from modern glibc, so overflow vectors use ``read``/``scanf``/``fgets``.
* vulnerable functions get neutral names (``echo_input``); only ret2win challenges
  contain a shell/flag-granting function (``win``/``backdoor``/…).
* plain-ROP and SROP challenges are small DYNAMIC binaries carrying a *controlled*
  gadget set via top-level inline asm — ROP gets arg-setup gadgets (pop rdi/rsi/rdx),
  SROP is deliberately register-starved (syscall + pop rax only) — so the two are
  genuinely different binaries, not the same one wearing two labels.
* ret2dlresolve challenges expose no exec import and no output/leak primitive (the
  conditions under which dlresolve is the actual fallback).
"""

from __future__ import annotations

from dataclasses import dataclass

# Exploit-archetype labels the classifier can predict, plus "none" (hardened/no vuln).
LABELS = (
    "ret2win",
    "ret2shellcode",
    "ret2libc",
    "rop",
    "srop",
    "format_string",
    "canary_leak",
    "ret2dlresolve",
    "none",
)


@dataclass(frozen=True)
class Challenge:
    name: str
    label: str
    source: str
    flags: tuple[str, ...]


# --- reusable C fragments ------------------------------------------------------

_READERS = {
    "read": ("#include <unistd.h>", "read(0, buf, 400);"),
    "scanf": ("#include <stdio.h>", 'scanf("%s", buf);'),
    "fgets": ("#include <stdio.h>", "fgets(buf, 400, stdin);"),
}

_SETUP = "setvbuf(stdout,0,2,0); setvbuf(stderr,0,2,0);"

# Common flag sets.
_NOPIE_NONX = ("-fno-stack-protector", "-no-pie", "-w")
_NOPIE_EXECSTACK = ("-fno-stack-protector", "-no-pie", "-z", "execstack", "-w")
_HARDENED = (
    "-fstack-protector-all", "-pie", "-fPIE",
    "-Wl,-z,relro,-z,now", "-D_FORTIFY_SOURCE=2", "-O2", "-w",
)
_CANARY_NOPIE = ("-fstack-protector-all", "-no-pie", "-w")


# --- per-label generators ------------------------------------------------------


def _ret2win() -> list[Challenge]:
    out = []
    winners = {
        "win": 'void win(void){ system("/bin/sh"); }',
        "backdoor": 'void backdoor(void){ system("/bin/sh"); }',
        "get_shell": 'void get_shell(void){ system("/bin/sh"); }',
        "print_flag": 'void print_flag(void){ system("/bin/cat flag.txt"); }',
    }
    for wname, wsrc in winners.items():
        for rname, (inc, rd) in list(_READERS.items())[:2]:  # read, scanf
            src = (
                f"{inc}\n#include <stdio.h>\n#include <stdlib.h>\n"
                f"{wsrc}\n"
                f"void echo_input(void){{ char buf[64]; {rd} puts(buf); }}\n"
                f"int main(void){{ {_SETUP} echo_input(); return 0; }}\n"
            )
            out.append(Challenge(f"ret2win_{wname}_{rname}", "ret2win", src, _NOPIE_NONX))
    return out


def _ret2shellcode() -> list[Challenge]:
    out = []
    for rname, (inc, rd) in _READERS.items():
        for n in (64, 128):
            src = (
                f"{inc}\n#include <stdio.h>\n"
                f"void echo_input(void){{ char buf[{n}]; {rd} }}\n"
                f"int main(void){{ {_SETUP} echo_input(); return 0; }}\n"
            )
            out.append(
                Challenge(f"shellcode_{rname}_{n}", "ret2shellcode", src, _NOPIE_EXECSTACK)
            )
    # one more to round out
    out.append(
        Challenge(
            "shellcode_read_big",
            "ret2shellcode",
            "#include <unistd.h>\nvoid echo_input(void){ char buf[256]; read(0,buf,1024); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            _NOPIE_EXECSTACK,
        )
    )
    return out


def _ret2libc() -> list[Challenge]:
    out = []
    # ret2system: system import + "/bin/sh" string present, called from a neutral func.
    for rname, (inc, rd) in _READERS.items():
        src = (
            f"{inc}\n#include <stdio.h>\n#include <stdlib.h>\n"
            'void run_cmd(char *s){ system(s); }\n'
            f"void echo_input(void){{ char buf[64]; {rd} if(buf[0]==0) run_cmd(\"/bin/sh\"); }}\n"
            f"int main(void){{ {_SETUP} echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"ret2libc_system_{rname}", "ret2libc", src, _NOPIE_NONX))
    # leak-based: puts available to leak libc, no system, no win.
    for rname, (inc, rd) in _READERS.items():
        src = (
            f"{inc}\n#include <stdio.h>\n"
            f"void echo_input(void){{ char buf[64]; {rd} puts(buf); }}\n"
            f"int main(void){{ {_SETUP} puts(\"go\"); echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"ret2libc_leak_{rname}", "ret2libc", src, _NOPIE_NONX))
    # one printf-free extra using write as leak
    out.append(
        Challenge(
            "ret2libc_write_leak",
            "ret2libc",
            "#include <unistd.h>\nvoid echo_input(void){ char buf[64]; read(0,buf,400);"
            " write(1,buf,16); }\nint main(void){ echo_input(); return 0; }\n",
            _NOPIE_NONX,
        )
    )
    return out


_ROP_GADGETS = (
    '__asm__(".intel_syntax noprefix\\n.globl _g\\n_g:\\n'
    "pop rdi\\n ret\\n pop rsi\\n ret\\n pop rdx\\n ret\\n pop rax\\n ret\\n syscall\\n ret\\n"
    '.att_syntax prefix\\n");'
)
_SROP_GADGETS = (
    '__asm__(".intel_syntax noprefix\\n.globl _g\\n_g:\\n'
    "pop rax\\n ret\\n syscall\\n ret\\n"
    '.att_syntax prefix\\n");'
)


def _rop() -> list[Challenge]:
    out = []
    for rname, (inc, rd) in _READERS.items():
        for n in (64, 200):
            src = (
                f"{inc}\n{_ROP_GADGETS}\n"
                f"void echo_input(void){{ char buf[{n}]; {rd} }}\n"
                f"int main(void){{ echo_input(); return 0; }}\n"
            )
            out.append(Challenge(f"rop_{rname}_{n}", "rop", src, _NOPIE_NONX))
    out.append(
        Challenge(
            "rop_read_plain",
            "rop",
            f"#include <unistd.h>\n{_ROP_GADGETS}\n"
            "void echo_input(void){ char buf[80]; read(0,buf,400); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            _NOPIE_NONX,
        )
    )
    return out


def _srop() -> list[Challenge]:
    out = []
    for rname, (inc, rd) in _READERS.items():
        src = (
            f"{inc}\n{_SROP_GADGETS}\n"
            f"void echo_input(void){{ char buf[64]; {rd} }}\n"
            f"int main(void){{ echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"srop_{rname}", "srop", src, _NOPIE_NONX))
    for n in (96, 160):
        src = (
            f"#include <unistd.h>\n{_SROP_GADGETS}\n"
            f"void echo_input(void){{ char buf[{n}]; read(0,buf,512); }}\n"
            f"int main(void){{ echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"srop_read_{n}", "srop", src, _NOPIE_NONX))
    return out


def _format_string() -> list[Challenge]:
    out = []
    for rname, (inc, rd) in _READERS.items():
        for n in (64, 128):
            src = (
                f"{inc}\n#include <stdio.h>\n"
                f"void echo_input(void){{ char buf[{n}]; {rd} printf(buf); }}\n"
                f"int main(void){{ {_SETUP} echo_input(); return 0; }}\n"
            )
            out.append(Challenge(f"fmt_{rname}_{n}", "format_string", src, _NOPIE_NONX))
    out.append(
        Challenge(
            "fmt_read_loop",
            "format_string",
            "#include <unistd.h>\n#include <stdio.h>\n"
            "void echo_input(void){ char buf[128]; read(0,buf,120); printf(buf); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            _NOPIE_NONX,
        )
    )
    return out


def _canary_leak() -> list[Challenge]:
    out = []
    # canary on; a puts() leak primitive (NOT printf, to avoid the format-string label);
    # an overflow reader past the canary.
    for rname, (inc, rd) in _READERS.items():
        src = (
            f"{inc}\n#include <stdio.h>\n"
            f"void echo_input(void){{ char buf[64]; puts(\"leak:\"); {rd} puts(buf); }}\n"
            f"int main(void){{ {_SETUP} echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"canary_{rname}", "canary_leak", src, _CANARY_NOPIE))
    for n in (48, 128):
        src = (
            f"#include <unistd.h>\n#include <stdio.h>\n"
            f"void echo_input(void){{ char buf[{n}]; read(0,buf,400); write(1,buf,16); }}\n"
            f"int main(void){{ echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"canary_read_{n}", "canary_leak", src, _CANARY_NOPIE))
    return out


def _ret2dlresolve() -> list[Challenge]:
    # dynamic, no-PIE, partial RELRO (relro but lazy), overflow reader, and crucially
    # NO exec import and NO output/leak primitive — the dlresolve fallback conditions.
    out = []
    flags = ("-fno-stack-protector", "-no-pie", "-Wl,-z,relro,-z,lazy", "-w")
    for rname, (inc, rd) in _READERS.items():
        src = (
            f"{inc}\n"
            f"void echo_input(void){{ char buf[64]; {rd} }}\n"
            f"int main(void){{ echo_input(); return 0; }}\n"
        )
        out.append(Challenge(f"dlresolve_{rname}", "ret2dlresolve", src, flags))
    out.append(
        Challenge(
            "dlresolve_read_big",
            "ret2dlresolve",
            "#include <unistd.h>\nvoid echo_input(void){ char buf[128]; read(0,buf,512); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            flags,
        )
    )
    return out


def _pie_variants() -> list[Challenge]:
    """Realistic PIE builds (the modern default) across labels — NOT shaped around the
    classifier, to check archetype signals survive position independence. dlresolve is
    excluded: it genuinely needs a fixed (no-PIE) image."""
    pie = ("-fno-stack-protector", "-fPIE", "-pie", "-w")
    pie_exec = ("-fno-stack-protector", "-fPIE", "-pie", "-z", "execstack", "-w")
    pie_canary = ("-fstack-protector-all", "-fPIE", "-pie", "-w")
    out = [
        Challenge(
            "pie_ret2win",
            "ret2win",
            "#include <unistd.h>\n#include <stdlib.h>\n#include <stdio.h>\n"
            'void win(void){ system("/bin/sh"); }\n'
            "void echo_input(void){ char buf[64]; read(0,buf,400); puts(buf); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            pie,
        ),
        Challenge(
            "pie_shellcode",
            "ret2shellcode",
            "#include <unistd.h>\nvoid echo_input(void){ char buf[64]; read(0,buf,400); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            pie_exec,
        ),
        Challenge(
            "pie_ret2libc_system",
            "ret2libc",
            "#include <unistd.h>\n#include <stdlib.h>\n"
            'void run_cmd(char*s){ system(s); }\n'
            "void echo_input(void){ char buf[64]; read(0,buf,400);"
            ' if(!buf[0]) run_cmd("/bin/sh"); }\n'
            "int main(void){ echo_input(); return 0; }\n",
            pie,
        ),
        Challenge(
            "pie_ret2libc_leak",
            "ret2libc",
            "#include <unistd.h>\n#include <stdio.h>\n"
            "void echo_input(void){ char buf[64]; read(0,buf,400); puts(buf); }\n"
            "int main(void){ puts(\"hi\"); echo_input(); return 0; }\n",
            pie,
        ),
        Challenge(
            "pie_rop",
            "rop",
            f"#include <unistd.h>\n{_ROP_GADGETS}\n"
            "void echo_input(void){ char buf[64]; read(0,buf,400); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            pie,
        ),
        Challenge(
            "pie_srop",
            "srop",
            f"#include <unistd.h>\n{_SROP_GADGETS}\n"
            "void echo_input(void){ char buf[64]; read(0,buf,400); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            pie,
        ),
        Challenge(
            "pie_fmt",
            "format_string",
            "#include <unistd.h>\n#include <stdio.h>\n"
            "void echo_input(void){ char buf[128]; read(0,buf,120); printf(buf); }\n"
            "int main(void){ echo_input(); return 0; }\n",
            pie,
        ),
        Challenge(
            "pie_canary",
            "canary_leak",
            "#include <unistd.h>\n#include <stdio.h>\n"
            'void echo_input(void){ char buf[64]; puts("leak:"); read(0,buf,400); puts(buf); }\n'
            "int main(void){ echo_input(); return 0; }\n",
            pie_canary,
        ),
    ]
    return out


def _none() -> list[Challenge]:
    out = []
    srcs = {
        "none_strncpy": (
            "#include <stdio.h>\n#include <string.h>\n"
            "int main(int c,char**v){ char b[64]; if(c>1){ strncpy(b,v[1],63); b[63]=0;"
            ' printf("%s\\n", b);} return 0; }\n'
        ),
        "none_bounded_fgets": (
            "#include <stdio.h>\n"
            'int main(void){ char b[64]; if(fgets(b,sizeof b,stdin)) printf("%s", b);'
            " return 0; }\n"
        ),
        "none_hello": '#include <stdio.h>\nint main(void){ puts("hello"); return 0; }\n',
        "none_atoi": (
            "#include <stdio.h>\n#include <stdlib.h>\n"
            'int main(int c,char**v){ if(c>1) printf("%d\\n", atoi(v[1])); return 0; }\n'
        ),
        "none_strlen": (
            "#include <stdio.h>\n#include <string.h>\n"
            'int main(int c,char**v){ if(c>1) printf("%zu\\n", strlen(v[1])); return 0; }\n'
        ),
    }
    for name, src in srcs.items():
        out.append(Challenge(name, "none", src, _HARDENED))
    return out


def builtin_corpus() -> list[Challenge]:
    """The full labeled corpus (~57 binaries)."""
    corpus: list[Challenge] = []
    for gen in (
        _ret2win,
        _ret2shellcode,
        _ret2libc,
        _rop,
        _srop,
        _format_string,
        _canary_leak,
        _ret2dlresolve,
        _pie_variants,
        _none,
    ):
        corpus.extend(gen())
    return corpus


def corpus_by_label() -> dict[str, int]:
    counts: dict[str, int] = {}
    for ch in builtin_corpus():
        counts[ch.label] = counts.get(ch.label, 0) + 1
    return counts
