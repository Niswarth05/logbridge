"""Read-only structural relationships. Never use these as parser identities."""

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from itertools import combinations

from logbridge.candidate_mapping import optional_decisions
from logbridge.field_aliases import EPOCH_KEYS, canonical
from logbridge.fingerprint import structural_fingerprint
from logbridge.mapping_evidence import valid_epochs, validation_counts
from logbridge.parsers import ParseError
from logbridge.records import MAX_FIELDS, record_body
from logbridge.tabular import DELIMITERS, columns
from logbridge.unknown_analysis import _decoded, _layout_problem, _row

RELATION_VERSION = 1
MAX_SHAPES = 256
# Fixed header grammars. Inspect a bounded prefix and never export header values.
_CLOCK = r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
_DATED = rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}} {_CLOCK},[0-9]{{3}}"
_SYSLOG = re.compile(
    rf"[A-Z][a-z]{{2}} +[0-9]{{1,2}} {_CLOCK} [^ ]+ "
    r"([\w./-]+)(?:\(([\w.-]+)\))?(?:\[[0-9]+\])?: +"
)
_LOGGER = re.compile(
    rf"(?:[0-9]{{6}} [0-9]{{6}} [0-9]+|{_DATED}) (?:- )?([A-Z]+) +"
    r"(?:\[[^\]]+\] )?([\w.$]+): +"
)
_THREAD = re.compile(rf"{_DATED} - ([A-Z]+) +\[[^\]]*:([\w.$]+@[0-9]+)\] - +")
_WORD = re.compile(r"[A-Za-z]{2,32}(?=\s|$)")
_TAG = re.compile(r"[A-Z][A-Z0-9_-]{1,31}")


@dataclass(frozen=True, order=True, slots=True)
class Shape:
    """Value-free sample signature with private equality checks for markers."""

    fingerprint: str
    kind: str
    anchor: str = ""
    delimiter: str = ""
    keys: tuple[str, ...] = ()
    types: tuple[str, ...] = ()

    @property
    def names(self) -> tuple[str, ...]:
        return self.keys or tuple(str(i) for i in range(len(self.types)))


def _hash(text: str) -> str:
    return sha256(text.encode()).hexdigest()


def _envelope(body: str) -> tuple[str, str] | None:
    prefix = body[:1024]
    for pattern, kind in (
        (_SYSLOG, "syslog"),
        (_LOGGER, "logger"),
        (_THREAD, "thread"),
    ):
        match = pattern.match(prefix)
        if match:
            # A parenthesized module may be invoked by multiple programs.
            emitter = (
                (match[2] or match[1])
                if pattern is _SYSLOG
                else " ".join(match.groups())
            )
            word = _WORD.match(prefix, match.end())
            return kind, _hash(emitter + " " + (word[0] if word else ""))
    return None


def describe(raw: str, fingerprint: str | None = None) -> Shape:
    """Describe a bounded record without changing its original fingerprint."""
    body = record_body(raw)
    fp = fingerprint or structural_fingerprint(raw)
    if envelope := _envelope(body):
        return Shape(fp, *envelope)
    row = _row(body)
    if any(row.keys) and not _layout_problem(row):
        leading = row.keys[0] is None
        fields = row.fields[int(leading) :]
        return Shape(
            fp,
            "key_value",
            _hash(row.fields[0].value) if leading else "",
            next(iter(row.delimiters), ""),
            tuple(f.key for f in fields),
            tuple(f.kind for f in fields),
        )
    options = []
    for delimiter in DELIMITERS:
        if delimiter not in body:
            continue
        try:
            cells = columns(body, delimiter)
        except ParseError:
            continue
        if len(cells) > 1:
            options.append((delimiter, cells))
    if len(options) == 1 and not any(row.keys):
        delimiter, cells = options[0]
        tag = _hash(cells[0]) if _TAG.fullmatch(cells[0]) else ""
        return Shape(
            fp,
            "columns",
            tag,
            delimiter,
            (),
            tuple(_decoded(v, None).kind for v in cells),
        )
    return Shape(
        fp, "ambiguous" if len(options) > 1 or _layout_problem(row) else "opaque"
    )


def _domain(kind: str) -> str:
    if kind in ("ipv4", "ipv6"):
        return "ip"
    if kind in ("integer", "number"):
        return "number"
    return kind


def _related(a: Shape, b: Shape) -> bool:
    if (a.kind, a.anchor, a.delimiter) != (b.kind, b.anchor, b.delimiter):
        return False
    if a.fingerprint == b.fingerprint:
        return True
    if a.kind == "key_value":
        common = len(set(a.keys) & set(b.keys))
        if not a.anchor:
            return common >= 3 and common * 4 >= 3 * len(set(a.keys) | set(b.keys))
        return common >= 2 and common * 2 >= max(len(a.keys), len(b.keys))
    if a.kind == "columns" and a.anchor:
        return (
            min(len(a.types), len(b.types)) >= 3
            and abs(len(a.types) - len(b.types)) <= 2
        )
    return False


def _conflicts(shapes: Iterable[Shape]) -> set[str]:
    domains = defaultdict(set)
    for shape in shapes:
        for name, kind in zip(shape.names, shape.types, strict=True):
            if kind != "empty":
                domains[name].add(_domain(kind))
    return {name for name, values in domains.items() if len(values) > 1}


@dataclass(slots=True)
class Relations:
    """Each partition is a complete, type-consistent neighborhood or a singleton."""

    families: dict[Shape, Shape]
    conflicts: dict[Shape, set[str]]
    ambiguous: set[Shape]


class ComparisonLimit(ValueError):
    """The comparison would exceed the bounded structural graph."""


def relate(shapes: Iterable[Shape]) -> Relations:
    """Require direct agreement across all variants. Never chain weak matches."""
    unique = set(shapes)
    if len(unique) > MAX_SHAPES:
        raise ComparisonLimit("Too many structural variants for one comparison.")
    neighbors = {s: {s} for s in unique}
    for a, b in combinations(sorted(unique), 2):
        if _related(a, b):
            neighbors[a].add(b)
            neighbors[b].add(a)
    families = {}
    conflicts = {}
    ambiguous = set()
    for shape, peers in neighbors.items():
        conflicts[shape] = _conflicts(peers)
        if (
            any(neighbors[peer] != peers for peer in peers)
            or len({n for p in peers for n in p.names}) > MAX_FIELDS
        ):
            ambiguous.add(shape)
        families[shape] = (
            shape if conflicts[shape] or shape in ambiguous else min(peers)
        )
    return Relations(families, conflicts, ambiguous)


def _presence(counts: Counter[Shape]) -> tuple[list[dict], bool]:
    total = counts.total()
    observed = defaultdict(Counter)
    order = set()
    for shape, count in counts.items():
        order.add(shape.keys)
        for name, kind in zip(shape.names, shape.types, strict=True):
            observed[name][kind] += count
    # Compare relative order even when a key is absent in some observations.
    precedes = set()
    unstable = False
    for keys in order:
        for first, second in combinations(keys, 2):
            if (second, first) in precedes:
                unstable = True
            precedes.add((first, second))
    fields = []
    for name in sorted(observed, key=None if next(iter(counts)).keys else int):
        types = observed[name]
        present = types.total()
        fields.append(
            dict(
                field=name,
                present=present,
                missing=total - present,
                empty=types["empty"],
                presence_ratio=present / total,
                types=dict(sorted(types.items())),
                status="always_present" if present == total else "optional",
            )
        )
    return fields, unstable


def _optional(fields: list[dict], records: Iterable[str], total: int) -> list[dict]:
    """Aggregate compatible nonempty values from distinct aligned key-value bodies."""
    keys = {f["field"] for f in fields if f["missing"] or f["empty"]}
    if not keys:
        return []
    evidence = defaultdict(Counter)
    for body in records:
        for field in _row(body).fields:
            if field.key in keys and field.kind != "empty":
                counts = evidence[field.key]
                if unit := EPOCH_KEYS.get(canonical(field.key)):
                    counts["valid_epoch"] += valid_epochs([field.value], unit)
                else:
                    counts.update(validation_counts([(field.kind, field.value)]))
    return optional_decisions(fields, total, evidence)


def summarize(samples: Iterable[tuple[str, str]], selected: str) -> dict:
    """Compare retained bodies by group ID. Return aggregates only, never anchors."""
    distinct = defaultdict(dict)
    local = Counter()
    for gid, raw in samples:
        shape = describe(raw, gid.removeprefix("v1-"))
        if shape not in distinct and len(distinct) >= MAX_SHAPES:
            raise ComparisonLimit("Too many structural variants.")
        body = record_body(raw)
        distinct[shape][_hash(body)] = body
        if gid == selected:
            local[shape] += 1
    relations = relate(distinct)
    reports = []
    for family in sorted({relations.families[s] for s in local}):
        members = sorted(s for s in distinct if relations.families[s] == family)
        counts = Counter({s: len(distinct[s]) for s in members})
        fields, unstable = _presence(counts)
        variants = [
            dict(
                group_id="v1-" + s.fingerprint,
                distinct=counts[s],
                keys=s.keys,
                types=s.types,
            )
            for s in members
        ]
        reasons = []
        if family in relations.ambiguous:
            reasons.append("Overlapping candidates do not all agree. Kept separate.")
        if relations.conflicts[family]:
            reasons.append(
                "Incompatible nonempty types in related layouts. Kept separate."
            )
        if family.kind in ("syslog", "logger", "thread"):
            reasons.append(
                "Compared header and message markers within the original fingerprint. Message contents remain opaque."
            )
        elif family.kind in ("ambiguous", "opaque"):
            reasons.append(
                "No reliable field alignment. The original fingerprint is only a shape match."
            )
        elif family.kind == "columns" and not family.anchor:
            reasons.append(
                "No leading format marker. Width and types alone cannot link other fingerprints."
            )
        elif len(members) > 1:
            reasons.append(
                "All variants agree on a marker or shared keys and compatible value types."
            )
        if counts.total() < 2:
            reasons.append("Only one distinct observation. Collect more examples.")
        if unstable:
            reasons.append("Shared fields appear in different orders.")
        optional = []
        if (
            family.kind == "key_value"
            and family not in relations.ambiguous
            and not relations.conflicts[family]
        ):
            optional = _optional(
                fields,
                (body for s in members for body in distinct[s].values()),
                counts.total(),
            )
        reports.append(
            dict(
                kind=family.kind,
                delimiter=family.delimiter,
                distinct=counts.total(),
                variants=variants,
                optional_mappings=optional,
                fields=fields,
                unstable_order=unstable,
                conflicting_fields=sorted(relations.conflicts[family]),
                explanations=reasons,
            )
        )
    kept = sum(len(distinct[s]) for s in local)
    return dict(
        version=RELATION_VERSION,
        distinct=kept,
        duplicates=local.total() - kept,
        variants=len(local),
        families=reports,
    )


def representatives(profiles: list[tuple[bytes, Shape]], limit: int) -> set[int]:
    """Select indices from the writer's bounded window, newest observation first."""
    if len(profiles) <= limit:
        return set(range(len(profiles)))
    # Keep a recent example of each observed structure before filling with other bodies.
    by_shape = {}
    for i, (_, shape) in enumerate(profiles):
        by_shape.setdefault(shape, i)
    priority = list(by_shape.values())
    if limit >= 3:
        priority.append(len(profiles) - 1)
    selected = {}
    for i in [*priority, *range(len(profiles))]:
        selected.setdefault(profiles[i][0], i)
        if len(selected) == limit:
            break
    keep = set(selected.values())
    # Preserve duplicate observations when there aren't enough distinct bodies.
    for index in range(len(profiles)):
        if len(keep) == limit:
            break
        keep.add(index)
    return keep
