"""BinExplain CLI entry point.

The `analyze` command runs Phase 0 static recon (core.recon) and renders dense facts —
a human view, or `--json` for tooling. Heavy imports are function-local so `version`
stays instant and importing this module never pulls in the analysis engines.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import typer
from rich.console import Console

app = typer.Typer(
    add_completion=True,
    help="Fast CTF binary-exploitation analysis workbench.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def analyze(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit structured JSON instead of a human view."
    ),
    gadgets: bool = typer.Option(
        False, "--gadgets", "-G", help="Enumerate ALL ROP gadgets (slower; off by default)."
    ),
    disasm: bool = typer.Option(
        True, "--disasm/--no-disasm", help="Auto-disassemble input-reader call sites."
    ),
) -> None:
    """Run static recon on a binary: facts about format, protections, imports,
    strings, symbols, sections, ROP gadgets, and input-reader call sites, then rank
    the likely exploit archetypes. Deterministic and instant."""
    from core.archetypes import classify
    from core.recon import ReconOptions, run_recon

    report = run_recon(str(binary), ReconOptions(full_gadgets=gadgets, disasm=disasm))
    result = classify(report)

    if as_json:
        data = dataclasses.asdict(report)
        data["classification"] = dataclasses.asdict(result)
        console.print_json(data=data)
    else:
        from cli.render import render_classification, render_report

        render_report(report, console)
        render_classification(result, console)


@app.command()
def dynamic(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary (it WILL be run)."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit structured JSON instead of a human view."
    ),
    probe: bool = typer.Option(
        True, "--probe/--no-probe", help="Redirect-probe win-function candidates under gdb."
    ),
    symbolic: bool = typer.Option(
        False, "--symbolic", help="Run the angr leak-finder (opt-in; slow; hard timeout)."
    ),
    stdin_file: Path = typer.Option(
        None, "--stdin", exists=True, readable=True, help="Feed this file to the target's stdin."
    ),
    aslr: bool = typer.Option(
        False, "--aslr/--no-aslr", help="Keep ASLR on (default: off, for reproducible addresses)."
    ),
    timeout: float = typer.Option(
        5.0, "--timeout", help="Per-run / per-probe wall-clock seconds."
    ),
    symbolic_timeout: float = typer.Option(
        60.0, "--symbolic-timeout", help="Hard wall-clock bound for the angr search."
    ),
    max_probes: int = typer.Option(
        10, "--max-probes", help="How many top-ranked functions to probe."
    ),
) -> None:
    """Phase 3 dynamic analysis: EXECUTE the binary in a sandbox, trace a crash, probe
    win-function candidates by redirecting execution into them, and (opt-in) run the
    symbolic leak-finder. Out of the static hot path — this runs the target."""
    from core.dynamic import DynamicOptions, run_dynamic
    from core.recon import run_recon

    report = run_recon(str(binary))
    stdin_data = stdin_file.read_bytes() if stdin_file is not None else b""
    result = run_dynamic(
        str(binary),
        report,
        DynamicOptions(
            probe=probe,
            symbolic=symbolic,
            stdin_data=stdin_data,
            aslr_off=not aslr,
            run_timeout_s=timeout,
            symbolic_timeout_s=symbolic_timeout,
            max_probes=max_probes,
        ),
    )

    if as_json:
        console.print_json(data=dataclasses.asdict(result))
    else:
        from cli.render import render_dynamic

        render_dynamic(result, console)


@app.command()
def heap(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit structured JSON instead of a human view."
    ),
    run: bool = typer.Option(
        False, "--dynamic/--no-dynamic", help="Also RUN the target in the sandbox so glibc's "
        "own heap detector can corroborate a finding (opt-in; out of the hot path)."
    ),
    stdin_file: Path = typer.Option(
        None, "--stdin", exists=True, readable=True,
        help="Feed this file to the target's stdin during --dynamic corroboration."
    ),
    timeout: float = typer.Option(
        5.0, "--timeout", help="Wall-clock seconds for the --dynamic corroboration run."
    ),
) -> None:
    """Detect heap-bug patterns (use-after-free, double-free, heap overflow, dangling
    pointers), name the allocator PRIMITIVE each yields and the likely house-of technique,
    and explain the human exploit path. ASSIST-ONLY: heap is never auto-solved — findings
    are hypotheses with concrete evidence, honest about what static code underdetermines.
    Static by default; --dynamic runs the target so glibc's heap detector can corroborate."""
    from core.heap import HeapOptions, analyze_heap

    stdin_data = stdin_file.read_bytes() if stdin_file is not None else b""
    result = analyze_heap(
        str(binary),
        HeapOptions(dynamic=run, dynamic_timeout_s=timeout, stdin_data=stdin_data),
    )

    if as_json:
        console.print_json(data=dataclasses.asdict(result))
    else:
        from cli.render import render_heap

        render_heap(result, console)


@app.command()
def explain(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit structured JSON instead of a human view."
    ),
    show_asm: bool = typer.Option(
        False, "--asm", help="Also show the raw disassembly under each function."
    ),
) -> None:
    """Plain-language walkthrough of a binary: for each significant function, what it
    does in everyday words (reads input, compares a value, runs a shell, prints a file),
    who calls it, and the dangerous calls / magic constants / format-string sinks it
    contains. Static only (never runs the target). Raw assembly is hidden unless --asm."""
    from core.explain import run_explain

    report = run_explain(str(binary), want_asm=show_asm)

    if as_json:
        console.print_json(data=dataclasses.asdict(report))
    else:
        from cli.render import render_explain

        render_explain(report, console, want_asm=show_asm)


@app.command()
def eval(
    keep: bool = typer.Option(
        False, "--keep", help="Keep the compiled corpus binaries instead of a temp dir."
    ),
) -> None:
    """Build the labeled corpus, classify each binary, and print precision/recall
    plus the confusion matrix (Phase 2 eval harness)."""
    import tempfile
    from pathlib import Path

    from core.eval import format_report, run_eval

    out_dir = Path(tempfile.mkdtemp(prefix="binexplain-eval-"))
    try:
        run = run_eval(out_dir)
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if run.compile_failures:
        console.print(f"[yellow]compile failures: {', '.join(run.compile_failures)}[/yellow]")
    console.print(format_report(run.metrics))
    if keep:
        console.print(f"\n[dim]corpus kept in {out_dir}[/dim]")


@app.command()
def bench(
    seed: int = typer.Option(
        None, "--seed", help="Seed the generator for a reproducible corpus (default: random; "
        "with --runs, the first seed, defaulting to 1)."
    ),
    runs: int = typer.Option(
        1, "--runs", min=1, help="Run this many consecutive seeds and average the solve "
        "rate, reporting the lowest/highest across runs (the seed-to-seed spread)."
    ),
    timeout: float = typer.Option(
        120.0, "--timeout", help="Hard wall-clock seconds per binary before counting a miss."
    ),
    keep: bool = typer.Option(
        False, "--keep", help="Keep the compiled corpus instead of a temp dir."
    ),
    heap: bool = typer.Option(
        True, "--heap/--no-heap", help="Also show the ASSIST-ONLY heap-detection "
        "precision/recall (shown separately; never folded into the solve rate)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the result as JSON."),
) -> None:
    """Solve benchmark: compile a fresh, randomised corpus (several variants per supported
    archetype, each with a unique sentinel flag) and measure the REAL end-to-end solve
    rate — a case counts only when `solve` captures that exact sentinel. Reports solve rate
    per archetype and overall, plus every miss with its honest blocker. This EXECUTES the
    targets; it is separate from the classification `eval`.

    Heap bugs are NOT auto-solved (assist-only), so they are NOT in the solve rate; with
    --heap (default) their detection precision/recall is shown in a separate section.

    With --runs N, runs N consecutive seeds (starting at --seed, or 1) and reports the mean
    solve rate per archetype and overall, plus the lowest and highest across the runs."""
    import tempfile
    from pathlib import Path as _Path

    from core.eval import (
        format_aggregate_report,
        format_heap_bench,
        format_solve_report,
        run_aggregate_solve_bench,
        run_heap_bench,
        run_solve_bench,
    )

    out_dir = _Path(tempfile.mkdtemp(prefix="binexplain-solvebench-"))
    try:
        if runs > 1:
            start = seed if seed is not None else 1
            seeds = list(range(start, start + runs))
            solve_result = run_aggregate_solve_bench(out_dir, seeds=seeds, timeout_s=timeout)
            solve_text = format_aggregate_report(solve_result)
        else:
            solve_result = run_solve_bench(out_dir, seed=seed, timeout_s=timeout)
            solve_text = format_solve_report(solve_result)

        # Heap is ASSIST-ONLY: reported in its own section, never folded into the solve rate.
        heap_report = run_heap_bench(out_dir / "heap") if heap else None

        if as_json:
            # One valid JSON document: the solve rate and the (separate) heap detection.
            payload = {"solve": dataclasses.asdict(solve_result)}
            if heap_report is not None:
                payload["heap_detection"] = dataclasses.asdict(heap_report)
            console.print_json(data=payload)
        else:
            console.print(solve_text)
            if heap_report is not None:
                console.print("\n" + format_heap_bench(heap_report))
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if keep:
        console.print(f"\n[dim]corpus kept in {out_dir}[/dim]")


@app.command()
def autopwn(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="The target binary (local copy, for recon)."
    ),
    remote: str = typer.Option(
        None, "--remote", help="Fire at a remote service instead of locally: host:port."
    ),
    script_only: bool = typer.Option(
        False, "--script-only", help="Generate the exploit/scaffold script but do not fire it."
    ),
    scaffold: bool = typer.Option(
        False,
        "--scaffold",
        help="On an unsolved run, emit a runnable 'you drive' scaffold instead of a "
        "one-line blocker. Default (solver-first) reports why it could not solve.",
    ),
    deep: bool = typer.Option(
        False, "--deep", help="Trade time for coverage: extend every time budget, run angr "
        "harder, try every ranked candidate, and brute more rounds / chains. Still honours a "
        "(larger) hard timeout — never hangs. Default stays fast for live CTF.",
    ),
    libc: Path = typer.Option(
        None, "--libc", exists=True, help="libc ELF for leak resolution (remote ret2libc)."
    ),
    flag_cmd: str = typer.Option(
        "cat flag.txt flag /flag.txt /flag 2>/dev/null",
        "--flag-cmd",
        help="Shell command run on a popped shell to grab the flag.",
    ),
    output: Path = typer.Option(
        None, "--output", "-o", help="Write the generated pwntools script to this path."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the result as JSON."),
) -> None:
    """Phase 5 exploitation assist (solver-first): for a bounded class (ret2win, textbook
    ret2libc, simple format-string GOT overwrite, plain ROP) auto-build a pwntools
    exploit, fire it, and VERIFY a real flag/shell before reporting it. If it cannot
    solve, it prints a one-line 'unsolved: <blocker>' — pass --scaffold for a runnable
    'you drive' script instead. EXECUTES the target locally unless --remote or
    --script-only."""
    import dataclasses as _dc

    from core.exploit import AutopwnOptions, Target, parse_remote, run_autopwn

    if remote is not None:
        try:
            host, port = parse_remote(remote)
        except ValueError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1) from exc
        target = Target.remote(host, port)
    else:
        target = Target.local(str(binary))

    result = run_autopwn(
        str(binary),
        target,
        AutopwnOptions(
            fire=not script_only,
            libc_path=str(libc) if libc is not None else None,
            flag_cmd=flag_cmd,
            scaffold=scaffold,
            deep=deep,
        ),
    )

    if output is not None and result.script:
        output.write_text(result.script)

    if as_json:
        console.print_json(data=_dc.asdict(result))
    else:
        from cli.render import render_exploit

        render_exploit(result, console, script_path=str(output) if output else None)


@app.command()
def solve(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="The target binary (local copy, for recon)."
    ),
    remote: str = typer.Option(
        None, "--remote", help="Fire at a remote service instead of locally: host:port."
    ),
    script_only: bool = typer.Option(
        False, "--script-only", help="Generate the exploit/scaffold script but do not fire it."
    ),
    scaffold: bool = typer.Option(
        False, "--scaffold", help="On an unsolved run, emit a 'you drive' scaffold instead of "
        "a one-line blocker.",
    ),
    deep: bool = typer.Option(
        False, "--deep", help="Trade time for coverage: extend every time budget, run angr "
        "harder, try every ranked candidate, and brute more rounds / chains. Still honours a "
        "(larger) hard timeout — never hangs. Default stays fast for live CTF.",
    ),
    libc: Path = typer.Option(
        None, "--libc", exists=True, help="libc ELF for leak resolution (remote ret2libc)."
    ),
    flag_cmd: str = typer.Option(
        "cat flag.txt flag /flag.txt /flag 2>/dev/null",
        "--flag-cmd",
        help="Shell command run on a popped shell to grab the flag.",
    ),
    env: list[str] = typer.Option(
        None, "--env", "-e", help="KEY=VALUE env var for local firing (repeatable) — e.g. a "
        "planted FLAG for a getenv-based challenge.",
    ),
    fuzz: bool = typer.Option(
        False, "--fuzz", help="Run a fuzzing discovery pass FIRST (opt-in; slow): find a "
        "crash and, if it gives RIP control, chain it into the solve.",
    ),
    fuzz_budget: float = typer.Option(
        60.0, "--fuzz-budget", help="Wall-clock seconds for the --fuzz campaign."
    ),
    output: Path = typer.Option(
        None, "--output", "-o", help="Write the generated pwntools script to this path."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the result as JSON."),
) -> None:
    """One-shot end-to-end solve: recon -> classify -> dynamic -> autopwn. Picks the top
    archetype, attempts a VERIFIED solve, and prints either the captured flag or a
    one-line 'unsolved: <blocker>'. EXECUTES the target locally unless --remote or
    --script-only. With --fuzz, a time-budgeted fuzzing pass runs first to DISCOVER a crash
    and chain it in. The individual `analyze`, `dynamic`, `fuzz`, and `autopwn` commands
    remain."""
    import dataclasses as _dc

    from core.exploit import AutopwnOptions, Target, parse_remote, run_solve
    from core.fuzz import FuzzOptions

    env_map: dict[str, str] = {}
    for item in env or []:
        key, sep, val = item.partition("=")
        if not sep:
            console.print(f"[red]--env expects KEY=VALUE, got {item!r}[/red]")
            raise typer.Exit(code=1)
        env_map[key] = val

    if remote is not None:
        try:
            host, port = parse_remote(remote)
        except ValueError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1) from exc
        target = Target.remote(host, port)
    else:
        target = Target.local(str(binary), env=env_map)

    sr = run_solve(
        str(binary),
        target,
        AutopwnOptions(
            fire=not script_only,
            libc_path=str(libc) if libc is not None else None,
            flag_cmd=flag_cmd,
            scaffold=scaffold,
            deep=deep,
        ),
        fuzz=fuzz,
        fuzz_opts=FuzzOptions(budget_s=fuzz_budget) if fuzz else None,
    )

    if output is not None and sr.result is not None and sr.result.script:
        output.write_text(sr.result.script)

    if as_json:
        console.print_json(data=_dc.asdict(sr))
    else:
        from cli.render import render_solve

        render_solve(sr, console, script_path=str(output) if output else None)


@app.command()
def fuzz(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary (it WILL be run)."
    ),
    budget: float = typer.Option(
        60.0, "--budget", help="Wall-clock seconds for the campaign (opt-in; out of the hot path)."
    ),
    seeds: Path = typer.Option(
        None, "--seeds", exists=True, help="Directory of seed inputs (else synthetic seeds)."
    ),
    first: bool = typer.Option(
        False, "--first", help="Stop at the first crash instead of using the whole budget."
    ),
    keep: Path = typer.Option(
        None, "--keep", help="Directory to keep crashing inputs in (else a temp dir)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the result as JSON."),
) -> None:
    """Fuzzing-based bug DISCOVERY: drive AFL++ on a source-less binary for a time-budgeted
    campaign, collect crashes, and triage each one (signal, RIP/register control, write
    primitive) with an honest exploitability verdict. EXECUTES the target. Opt-in and
    bounded — never on the static hot path. No crash in the budget is reported plainly,
    not as a failure."""
    from core.fuzz import FuzzOptions, run_fuzz

    report = run_fuzz(
        str(binary),
        FuzzOptions(
            budget_s=budget,
            corpus_dir=str(seeds) if seeds else None,
            stop_on_first_crash=first,
            durable_dir=str(keep) if keep else None,
        ),
    )

    if as_json:
        console.print_json(data=dataclasses.asdict(report))
    else:
        from cli.render import render_fuzz

        render_fuzz(report, console)


@app.command()
def decode(
    data: str = typer.Argument(..., help="The string/blob to auto-decode."),
    xor_key: str = typer.Option(
        None, "--xor-key", help="Apply this repeating-key XOR first (known multi-byte key)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit structured JSON."),
) -> None:
    """Auto-detect and peel common encodings (base64/32/58/85, hex, URL, HTML entities,
    quoted-printable, gzip/zlib/bzip2/xz, rot-N/Atbash/ROT47/A1Z26/Morse), chaining obvious
    layers, and fall back to ranked classical-cipher and XOR guesses when nothing standard
    matches. Keyed artifacts (JWT, PGP, ciphertext) are named, not fake-decoded. Each step
    prints the equivalent Linux one-liner as a learning aid. Deterministic and instant."""
    from core.decode import auto_decode

    result = auto_decode(data, xor_key=xor_key)
    if as_json:
        console.print_json(data=dataclasses.asdict(result))
    else:
        from cli.render import render_decode

        render_decode(result, console)


@app.command()
def identify(
    data: str = typer.Argument(..., help="A string, hash, or a path to a file to identify."),
    crack: bool = typer.Option(
        False, "--crack", help="Also try a small wordlist against a plain hex hash (opt-in)."
    ),
    wordlist: Path = typer.Option(
        None, "--wordlist", exists=True, readable=True,
        help="Wordlist file for --crack (one word per line); uses a tiny built-in list if omitted.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit structured JSON."),
) -> None:
    """Identify what a blob is: likely hash type (by length/format), file type (by magic
    bytes), and which encodings it carries. Pass --crack to try a small wordlist against a
    plain unsalted hex hash (graceful skip for salted/crypt hashes)."""
    from core.decode import crack_hash
    from core.decode import identify as run_identify

    path = Path(data)
    if path.exists() and path.is_file():
        raw = path.read_bytes()
        result = run_identify(raw, source=str(path), is_file=True)
    else:
        result = run_identify(data, source="<string>")

    crack_res = None
    if crack:
        words = None
        if wordlist is not None:
            words = [
                w.strip()
                for w in wordlist.read_text(errors="replace").splitlines()
                if w.strip()
            ]
        crack_res = crack_hash(data.strip(), wordlist=words)

    if as_json:
        payload = dataclasses.asdict(result)
        if crack_res is not None:
            payload["crack"] = dataclasses.asdict(crack_res)
        console.print_json(data=payload)
    else:
        from cli.render import render_identify

        render_identify(result, console, crack=crack_res)


@app.command()
def repl(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary (loaded once)."
    ),
    no_fire: bool = typer.Option(
        False, "--no-fire", help="In-REPL `solve` only generates scripts (does not run the target)."
    ),
) -> None:
    """Interactive workbench: load the binary once, then run recon / classify / explain /
    decode / identify / solve without reloading, keeping state between commands. Shows
    ghost-text suggesting the likely next step (e.g. `solve` once a bug is found). Uses
    prompt_toolkit for inline suggestions when installed, with a plain-input fallback."""
    from cli.repl import run_repl

    run_repl(str(binary), console, fire=not no_fire)


@app.command()
def trace(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary (it WILL be run)."
    ),
    stdin_file: Path = typer.Option(
        None, "--stdin", exists=True, readable=True,
        help="Feed this file to the target's stdin (else stdin is closed so it can't hang)."
    ),
    timeout: float = typer.Option(
        10.0, "--timeout", help="Hard wall-clock seconds per tracer run (never hangs)."
    ),
    strace: bool = typer.Option(
        True, "--strace/--no-strace", help="Trace syscalls with strace."
    ),
    ltrace: bool = typer.Option(
        True, "--ltrace/--no-ltrace", help="Trace library calls with ltrace."
    ),
    raw: bool = typer.Option(
        False, "--raw", help="Also show the exact strace/ltrace lines behind the translation."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit structured JSON instead of a human view."
    ),
) -> None:
    """Plain-language runtime trace: RUN the binary under strace + ltrace and say, in
    everyday words, what it did — opened which files, compared your input against which
    fixed strings (passwords/keys), ran which commands, read input, talked to the network.
    Leads with the lines that matter for CTF; raw tracer output is behind --raw. EXECUTES
    the target in a sandbox under a hard timeout (never hangs); out of the static hot path.
    Honest when a tracer is missing or can't attach (e.g. ltrace on a static binary)."""
    from core.behavior import TraceOptions, run_trace

    stdin_data = stdin_file.read_bytes() if stdin_file is not None else b""
    report = run_trace(
        str(binary),
        TraceOptions(
            stdin_data=stdin_data,
            timeout=timeout,
            want_strace=strace,
            want_ltrace=ltrace,
        ),
    )

    if as_json:
        console.print_json(data=dataclasses.asdict(report))
    else:
        from cli.render import render_trace

        render_trace(report, console, want_raw=raw)


@app.command()
def version() -> None:
    """Print the version."""
    console.print("binexplain 0.0.1")


if __name__ == "__main__":
    app()
