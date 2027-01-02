"""Checks of everything a model answers, apart from the code that asks it.

A note is kept only when its format, field and value are allowed, its record
was sent and has not expired, and its quote is in that record. A kept note is
still a proposal: nothing here can change an SSVC input or a decision.
"""
import re
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class Note(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    field: Literal["product", "placement", "authentication", "feature", "versions", "condition",
                   "impact", "alias", "reachability", "system_exposure", "automatable", "applicability", "question"]
    # The quote comes first, so a model finds the evidence before it concludes.
    quote: str = Field(max_length=300)
    value: str = Field(min_length=1,max_length=400)
    evidence_ids: list[str] = Field(max_length=6)
    confidence: Literal["low","medium","high"]
    assumptions: str = Field(max_length=400)
    missing: str = Field(max_length=400)


def _plain(text):
    return " ".join(str(text).split()).casefold()


def cited(note, sources):
    """The named records that contain the quote, or for an alias also the other name.

    Empty when a text is missing. This stops invented evidence. It does not
    show that the quote supports the value: an analyst has to read it.
    """
    quote = _plain(note.quote)
    if note.field in VALUES and len(quote.split()) < 3:
        return []  # a product name alone says nothing about an SSVC input
    texts = [quote] + ([_plain(note.value)] if note.field == "alias" else [])
    found = {t:[i for i in note.evidence_ids if any(t in _plain(v) for v in sources[i].values())] for t in texts}
    if any(len(t) < 3 or not ids for t,ids in found.items()):
        return []
    return [i for i in note.evidence_ids if any(i in ids for ids in found.values())]


# Words that can turn the meaning of a quote around.
_LIMITS = re.compile(r"\b(?:no|not|non|never|none|neither|nor|without|cannot|unable|prevents?|unless|if|only|when|"
                     r"requires?|unlikely|except)\b|n't\b",re.IGNORECASE)


def caution(note, sources):
    """A warning when the sentence around a quote is negated or has a condition."""
    quote = _plain(note.quote)
    for i in note.evidence_ids if quote else ():
        for text in sources[i].values():
            at = _plain(text).find(quote)
            if at < 0:
                continue
            plain = _plain(text)
            start = max(plain.rfind(stop,0,at)+2 if stop in plain[:at] else 0 for stop in (". ","; ","! ","? "))
            end = re.search(r"[.;!?](?: |$)",plain[at+len(quote):])
            sentence = plain[start:at+len(quote)+(end.start() if end else len(plain))]
            word = _LIMITS.search(sentence)
            if word:
                return f'The quoted sentence contains "{word[0]}". Check that it supports this value.'
    return ""


FIELDS = {"intelligence":("product","placement","authentication","feature","versions","condition","impact","alias"),
          "triage":("applicability","reachability","system_exposure","automatable","question")}
# No value says "not affected" or "unreachable": only a person can conclude that.
VALUES = {"applicability":{"likely_affected","needs_confirmation"},"reachability":{"possible"},"system_exposure":{"small","controlled","open"},
          "automatable":{"yes","no"}}
# Conditions of an attack describe the product. Only a person knows the asset.
CHECKS = {"authentication":"Who can sign in to the affected function on this asset?",
          "feature":"Is this feature or setting in use on this asset?",
          "versions":"Is the installed version in this range?"}


def _versions_found(note, sources):
    """Whether every version number of the value is in the records it cites."""
    text = " ".join(_plain(v) for i in note.evidence_ids for v in sources[i].values())
    known = {t.rstrip(".") for t in re.findall(r"\d[\w.]*",text)}
    wanted = {t.rstrip(".") for t in re.findall(r"\d[\w.]*",_plain(note.value))}
    return bool(wanted) and wanted <= known


def accept(raw, role, sources, dropped=None):
    """The notes that pass every check. One bad note does not discard the others.

    ``dropped`` collects how many notes failed which check.
    """
    dropped = Counter() if dropped is None else dropped
    if not isinstance(raw,dict) or set(raw)!={"notes"} or not isinstance(raw["notes"],list):
        raise ValueError("unexpected answer format")
    kept = []
    for item in raw["notes"][:20]:
        try:
            note = Note.model_validate(item)
        except ValidationError:
            dropped["wrong format"] += 1
            continue
        if note.field=="question":
            if not note.value.rstrip().endswith("?"):
                dropped["not a question"] += 1  # a claim in its place
                continue
            if not set(note.evidence_ids) <= sources.keys():
                dropped["unknown record"] += 1
                continue
            if note.quote.strip() and not cited(note,sources):
                note.quote = ""  # a question needs no evidence, but must not show a false one
        if not note.evidence_ids:  # the quote itself shows where it comes from
            quote = _plain(note.quote)
            note.evidence_ids = [i for i,r in sources.items()
                                 if len(quote)>=3 and any(quote in _plain(v) for v in r.values())][:6]
        if note.field not in FIELDS[role] or note.value not in VALUES.get(note.field,{note.value}):
            dropped["field or value not allowed"] += 1
            continue
        if not set(note.evidence_ids) <= sources.keys():
            dropped["unknown record"] += 1
            continue
        if note.field != "question":
            note.evidence_ids = cited(note,sources)  # only the records that say it
            if not note.evidence_ids:
                dropped["no matching quote"] += 1
                continue
        if note.field=="versions" and not _versions_found(note,sources):
            dropped["version not in the record"] += 1
            continue
        note.missing = note.missing or CHECKS.get(note.field,"")
        kept.append(note)
    answers = {}
    for note in kept:
        if note.field in VALUES:
            answers.setdefault(note.field,set()).add(note.value)
    split = {f for f,found in answers.items() if len(found)>1}
    dropped.update({"contradicts another note":sum(n.field in split for n in kept)} if split else {})
    kept = [n for n in kept if n.field not in split]
    if not kept:
        raise ValueError("no note is supported by its evidence")
    return kept[:10]
