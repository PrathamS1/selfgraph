from __future__ import annotations

import re
from collections.abc import Sequence
from typing import TypeVar

from .errors import ErrorCode, ValidationError
from .ids import type_name
from .models import Evidence, EvidenceInput, Extraction, InsertWarning

__all__ = ["PATTERNS", "Redact", "Redactor", "redacted_warning", "redactor"]

Redact = bool | Sequence[str]
_Quoted = TypeVar("_Quoted", Evidence, EvidenceInput)

_NAME = r"""\b[A-Za-z0-9_.-]{0,40}(?:key|secret|token|password|passwd|pwd)(?![A-Za-z0-9_.-])["']?[ \t]*"""
_QUOTED = r'"[^"\r\n]+"|' + r"'[^'\r\n]+'"
_VALUE = r"""[^ \t\r\n"'`,;&()]"""
PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("", r"<private>[\s\S]*?(?:</private>|(?![\s\S]))", "[private]"),
    (
        "",
        r"-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END[A-Z0-9 ]{0,40}PRIVATE KEY-----|(?![\s\S]))",
        "[redacted]",
    ),
    (r"\b[a-z][a-z0-9+.-]{0,30}://[^ \t\r\n:/?#@]{0,128}:", r"[^ \t\r\n/?#\[\]]+(?=@)", "[redacted]"),
    (r"\bBearer[ \t]+", r"(?=[A-Za-z._~+/=-]*[0-9])[A-Za-z0-9._~+/=-]{16,}", "[redacted]"),
    (r"\bAuthorization:[ \t]*Basic[ \t]+", r"[A-Za-z0-9+/]{8,}={0,2}", "[redacted]"),
    ("", r"\bsk-[A-Za-z0-9_-]{20,}", "[redacted]"),
    ("", r"\b[rs]k_live_[A-Za-z0-9]{16,}", "[redacted]"),
    ("", r"\bgh[oprsu]_[A-Za-z0-9]{20,}", "[redacted]"),
    ("", r"\bgithub_pat_[A-Za-z0-9_]{20,}", "[redacted]"),
    ("", r"\bglpat-[A-Za-z0-9_-]{20,}", "[redacted]"),
    ("", r"\bxox[bp]-[A-Za-z0-9-]{10,}", "[redacted]"),
    ("", r"\bAKIA[A-Z0-9]{16}\b", "[redacted]"),
    ("", r"\bAIza[A-Za-z0-9_-]{35}", "[redacted]"),
    (
        _NAME + r"=[ \t]*",
        _QUOTED + rf"""|(?![=>\[])(?={_VALUE}*[0-9])(?={_VALUE}*[A-Za-z]){_VALUE}{{6,}}(?![^ \t\r\n"'`,;&)])""",
        "[redacted]",
    ),
    (_NAME + r":[ \t]*", _QUOTED + rf"|(?={_VALUE}*[0-9]){_VALUE}{{8,}}", "[redacted]"),
)
_FLAGS = re.ASCII | re.IGNORECASE


def _search(pattern: re.Pattern[str], text: str, at: int) -> re.Match[str] | None:
    """Find a pattern's next match that is not empty.

    @param pattern (re.Pattern[str]): the compiled pattern.
    @param text (str): the text.
    @param at (int): the index to search from.
    @return (re.Match[str] | None): the match, or None when there is none.
    """
    match = pattern.search(text, at)
    while match is not None and not match.group(0):
        match = pattern.search(text, match.end() + 1) if match.end() < len(text) else None
    return match


def _shared_mask(match: re.Match[str]) -> tuple[str, str, bool]:
    """Read which shared pattern matched.

    @param match (re.Match[str]): a match of the joined shared patterns.
    @return (tuple[str, str, bool]): the text kept before the secret, its mask, and whether it is a private block.
    """
    index = next(i for i in range(len(PATTERNS)) if match.group(2 * i + 2) is not None)
    return match.group(2 * index + 1), PATTERNS[index][2], index == 0


class Redactor:
    def __init__(self, extra: Sequence[str] = ()) -> None:
        """Compile the shared patterns into one expression and each extra pattern alone, so its groups stay its own.

        @param extra (Sequence[str]): extra regular expressions whose matches are masked as secrets.
        """
        parts = [f"({before})({secret})" for before, secret, _ in PATTERNS]
        self._patterns = [re.compile(p, _FLAGS) for p in ("|".join(parts), *(f"(?:{p})" for p in extra))]

    def mask(self, text: str) -> tuple[str, int, int]:
        """Mask every private block and secret in a text, left to right, the earlier pattern first on a tie.

        @param text (str): the text.
        @return (tuple[str, int, int]): the masked text, the secrets masked, and the private blocks masked.
        """
        counts = [0, 0]
        out: list[str] = []
        at = 0
        found = [_search(p, text, 0) for p in self._patterns]
        while hits := [(m.start(), i, m) for i, m in enumerate(found) if m is not None]:
            start, which, match = min(hits, key=lambda hit: hit[:2])
            before, mask, private = _shared_mask(match) if which == 0 else ("", "[redacted]", False)
            counts[private] += 1
            out += [text[at:start], before, mask]
            at = match.end()
            found = [
                _search(p, text, at) if m is not None and m.start() < at else m
                for p, m in zip(self._patterns, found, strict=True)
            ]
        return "".join([*out, text[at:]]), counts[0], counts[1]

    def mask_evidence(self, evidence: list[_Quoted]) -> tuple[list[_Quoted], int, int]:
        """Mask the quote of every evidence record.

        @param evidence (list[Evidence] | list[EvidenceInput]): the evidence.
        @return (tuple[list, int, int]): the evidence with masked quotes, the secrets masked, and the private
            blocks masked.
        """
        secrets = private = 0
        out = []
        for ev in evidence:
            if ev.quote:
                quote, found, hidden = self.mask(ev.quote)
                secrets, private = secrets + found, private + hidden
                ev = ev.model_copy(update={"quote": quote})
            out.append(ev)
        return out, secrets, private

    def mask_quotes(self, facts: Extraction) -> tuple[Extraction, int, int]:
        """Mask every relation evidence quote of a set of facts.

        @param facts (Extraction): the facts.
        @return (tuple[Extraction, int, int]): the facts with masked quotes, the secrets masked, and the private
            blocks masked.
        """
        secrets = private = 0
        relations = []
        for rel in facts.relations:
            evidence, found, hidden = self.mask_evidence(rel.evidence)
            secrets, private = secrets + found, private + hidden
            relations.append(rel.model_copy(update={"evidence": evidence}))
        return facts.model_copy(update={"relations": relations}), secrets, private


_DEFAULT: list[Redactor] = []


def redactor(value: object, code: ErrorCode | None = None) -> Redactor | None:
    """Check a redact option and build its redactor: True for the shared patterns, False for none, or extra patterns.

    @param value (object): True, False, or a list of extra regular expressions masked along with the shared ones.
    @param code (ErrorCode | None): the error code for a bad value, or None for the ValidationError default.
    @return (Redactor | None): the redactor, or None when redaction is off.
    """
    if value is False:
        return None
    if value is True or (isinstance(value, list | tuple) and not value):
        if not _DEFAULT:
            _DEFAULT.append(Redactor())
        return _DEFAULT[0]
    if not isinstance(value, list | tuple) or not all(isinstance(p, str) and p for p in value):
        raise ValidationError(
            f"redact must be true, false, or a list of regular expressions, got {type_name(value)}",
            code=code,
            field="redact",
        )
    for pattern in value:
        try:
            re.compile(f"(?:{pattern})", _FLAGS)
        except re.error as exc:
            raise ValidationError(
                f"redact pattern {pattern!r} is not a valid regular expression", code=code, field="redact"
            ) from exc
    return Redactor(value)


def redacted_warning(secrets: int, private: int) -> list[InsertWarning]:
    """Report how many secrets and private blocks an insert masked, without their values.

    @param secrets (int): the secrets masked.
    @param private (int): the private blocks masked.
    @return (list[InsertWarning]): the redacted warning, or nothing when nothing was masked.
    """
    if not secrets and not private:
        return []
    message = (
        f"masked {secrets} secret{'' if secrets == 1 else 's'} and {private} private "
        f"block{'' if private == 1 else 's'} before the text was stored or sent to the LLM"
    )
    return [InsertWarning(code="redacted", message=message)]
