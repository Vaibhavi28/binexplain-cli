"""Public fuzzing entrypoint: ``run_fuzz(path, opts) -> FuzzReport``.

Fuzzing is slow and probabilistic, so (CLAUDE.md principle 5) it is strictly OPT-IN and
time-budgeted — never on the static hot path. This thin front door just packages the
options and calls the campaign conductor, which is bounded and total: it always returns a
useful :class:`FuzzReport` (crashes with evidence, or an honest "no crash in budget"), and
it honors the budget no matter what the target does.
"""

from __future__ import annotations

from dataclasses import dataclass

from .campaign import run_campaign
from .models import FuzzReport

DEFAULT_BUDGET_S = 60.0


@dataclass
class FuzzOptions:
    budget_s: float = DEFAULT_BUDGET_S  # wall-clock seconds for the campaign
    corpus_dir: str | None = None  # user-supplied seed corpus (wins over synthetic seeds)
    target_args: list[str] | None = None  # argv after the target; '@@' for a file input
    stop_on_first_crash: bool = False  # exit as soon as one crash is saved (fast chain)
    durable_dir: str | None = None  # where to keep crashing inputs (default: a temp dir)


def run_fuzz(path: str, opts: FuzzOptions | None = None) -> FuzzReport:
    opts = opts or FuzzOptions()
    return run_campaign(
        path,
        budget_s=opts.budget_s,
        corpus_dir=opts.corpus_dir,
        target_args=opts.target_args,
        stop_on_first_crash=opts.stop_on_first_crash,
        durable_dir=opts.durable_dir,
    )
