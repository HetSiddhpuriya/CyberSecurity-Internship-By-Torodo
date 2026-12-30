"""Version comparison for the three package ecosystems.

Read VERSION-RULES.md before you change anything here.

Every compare function returns -1 if a < b, 0 if a == b and 1 if a > b.
"""
from __future__ import annotations

import math
import re

_PEP440_RE = re.compile(
    r"^(?:(?P<epoch>\d+)!)?"
    r"(?P<rel>\d+(?:\.\d+)*)"
    r"(?:[.-]?(?P<pre_tag>alpha|beta|rc|a|b|c)(?P<pre_num>\d+))?"
    r"(?:\.post(?P<post>\d+))?"
    r"(?:\.dev(?P<dev>\d+))?$",
    re.IGNORECASE,
)
_PRE_MAP = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2, "c": 2}


# ---------------------------------------------------------------- jsreg (Semantic Versioning 2.0.0)
def _semver_parts(v: str) -> tuple[tuple[int, ...], list[str]]:
    v = v.strip()
    if v.startswith(("v", "V")):
        v = v[1:]
    v = v.split("+", 1)[0]                      # build metadata is ignored
    core, sep, pre = v.partition("-")
    numbers = tuple(int(x) for x in core.split("."))
    return numbers, (pre.split(".") if sep else [])


def semver_compare(a: str, b: str) -> int:
    na, pa = _semver_parts(a)
    nb, pb = _semver_parts(b)
    if na != nb:
        return -1 if na < nb else 1
    if not pa and not pb:
        return 0
    if not pa:                                  # a is a release, b is a pre-release
        return 1
    if not pb:
        return -1
    for x, y in zip(pa, pb):
        if x.isdigit() and y.isdigit():
            ix, iy = int(x), int(y)
            if ix != iy:
                return -1 if ix < iy else 1
            continue
        if x == y:
            continue
        if x.isdigit() and not y.isdigit():     # numeric identifiers sort before text ones
            return -1
        if y.isdigit() and not x.isdigit():
            return 1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


# ---------------------------------------------------------------- pyreg (PEP 440 subset)
def _parse_pep440(v: str) -> tuple[int, tuple[int, ...], tuple[int, int], int, float, bool]:
    m = _PEP440_RE.fullmatch(v.strip())
    if not m:
        raise ValueError(f"invalid pyreg version: {v!r}")
    epoch = int(m.group("epoch") or 0)
    rel_list = [int(x) for x in m.group("rel").split(".")]
    while rel_list and rel_list[-1] == 0:
        rel_list.pop()
    rel = tuple(rel_list)
    pre_tag = m.group("pre_tag")
    pre_num = m.group("pre_num")
    post = m.group("post")
    dev = m.group("dev")

    if pre_tag is not None:
        pre_key = (_PRE_MAP[pre_tag.lower()], int(pre_num))
    elif dev is not None and post is None:
        pre_key = (-1, 0)
    else:
        pre_key = (99, 0)

    post_key = -1 if post is None else int(post)
    dev_key = math.inf if dev is None else int(dev)
    is_pre = pre_tag is not None or dev is not None
    return epoch, rel, pre_key, post_key, dev_key, is_pre


def pep440_compare(a: str, b: str) -> int:
    ka = _parse_pep440(a)[:5]
    kb = _parse_pep440(b)[:5]
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    return 0


# ---------------------------------------------------------------- osdeb (Debian versions)
def _parse_deb(v: str) -> tuple[int, str, str]:
    s = v.strip()
    if ":" in s:
        ep_str, rest = s.split(":", 1)
        epoch = int(ep_str)
    else:
        epoch = 0
        rest = s
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    return epoch, upstream, revision


def _deb_char_order(ch: str | None) -> tuple[int, int]:
    if ch == "~":
        return (0, 0)
    if ch is None:
        return (1, 0)
    if ch.isascii() and ch.isalpha():
        return (2, ord(ch))
    return (3, ord(ch))


def _deb_str_compare(a: str, b: str) -> int:
    i, j = 0, 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        i0 = i
        while i < la and not a[i].isdigit():
            i += 1
        j0 = j
        while j < lb and not b[j].isdigit():
            j += 1
        nd_a, nd_b = a[i0:i], b[j0:j]
        for k in range(max(len(nd_a), len(nd_b))):
            ca = nd_a[k] if k < len(nd_a) else None
            cb = nd_b[k] if k < len(nd_b) else None
            oa, ob = _deb_char_order(ca), _deb_char_order(cb)
            if oa != ob:
                return -1 if oa < ob else 1

        i0 = i
        while i < la and a[i].isdigit():
            i += 1
        j0 = j
        while j < lb and b[j].isdigit():
            j += 1
        da = int(a[i0:i]) if i > i0 else 0
        db = int(b[j0:j]) if j > j0 else 0
        if da != db:
            return -1 if da < db else 1
    return 0


def deb_compare(a: str, b: str) -> int:
    ea, ua, ra = _parse_deb(a)
    eb, ub, rb = _parse_deb(b)
    if ea != eb:
        return -1 if ea < eb else 1
    cmp_up = _deb_str_compare(ua, ub)
    if cmp_up != 0:
        return cmp_up
    return _deb_str_compare(ra, rb)


COMPARATORS = {"jsreg": semver_compare, "pyreg": pep440_compare, "osdeb": deb_compare}


def compare(ecosystem: str, a: str, b: str) -> int:
    try:
        return COMPARATORS[ecosystem](a, b)
    except KeyError:
        raise ValueError(f"unknown ecosystem {ecosystem!r}") from None


def is_prerelease(ecosystem: str, v: str) -> bool:
    if ecosystem == "jsreg":
        return bool(_semver_parts(v)[1])
    if ecosystem == "pyreg":
        return _parse_pep440(v)[5]
    if ecosystem == "osdeb":
        return "~" in _parse_deb(v)[1]
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def major_part(ecosystem: str, v: str) -> tuple:
    """Return the major-version identifier used by VULN-POLICY.md section 10."""
    if ecosystem == "jsreg":
        return (_semver_parts(v)[0][0],)
    if ecosystem == "pyreg":
        epoch, rel, *_ = _parse_pep440(v)
        return (epoch, rel[0] if rel else 0)
    if ecosystem == "osdeb":
        epoch, upstream, _ = _parse_deb(v)
        m = re.match(r"(\d+)", upstream)
        return (epoch, int(m.group(1)) if m else upstream)
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def normalise_name(ecosystem: str, name: str) -> str:
    s = name.strip().lower()
    if ecosystem == "pyreg":
        s = re.sub(r"[-_.]+", "-", s)
    return s
