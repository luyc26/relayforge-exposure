import re
from typing import Any, List, Optional, Tuple

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ECOSYSTEMS = {"plain", "wren", "heron", "crane"}

PLAIN_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
NUM_RE = re.compile(r"^(0|[1-9]\d{0,8})$")
WREN_IDENT_RE = re.compile(r"^[0-9A-Za-z-]+$")


def is_id(s: Any) -> bool:
    return isinstance(s, str) and bool(ID_RE.fullmatch(s))


def is_pkg(s: Any) -> bool:
    return isinstance(s, str) and bool(PKG_RE.fullmatch(s))


def is_ecosystem(s: Any) -> bool:
    return isinstance(s, str) and s in ECOSYSTEMS


def _valid_len(v: Any) -> bool:
    return isinstance(v, str) and 1 <= len(v) <= 64


def _parse_plain(v: str) -> Optional[Tuple[int, int, int]]:
    m = PLAIN_RE.fullmatch(v)
    if not m:
        return None
    return tuple(int(x) for x in m.groups())  # type: ignore


def _parse_wren(v: str):
    # MAJOR.MINOR.PATCH[-prerelease][+build]
    if not _valid_len(v):
        return None
    core = v
    build = None
    pre = None
    if '+' in core:
        core, build = core.split('+', 1)
        if build == '' or not _valid_wren_dot_ids(build, allow_numeric_leading_zero=False):
            # build metadata identifiers: 1+ of 0-9A-Za-z- separated by dots
            # no numeric-leading-zero restriction stated except identifiers chars; but numeric identifiers in prerelease must be number
            pass
        if not _valid_wren_build(build):
            return None
    if '-' in core:
        core, pre = core.split('-', 1)
        if not _valid_wren_prerelease(pre):
            return None
    m = PLAIN_RE.fullmatch(core)
    if not m:
        return None
    nums = tuple(int(x) for x in m.groups())
    pre_parts = pre.split('.') if pre is not None else None
    build_parts = build.split('.') if build is not None else None
    return (nums, pre_parts, build_parts)


def _valid_wren_build(s: str) -> bool:
    if s == '':
        return False
    parts = s.split('.')
    for p in parts:
        if p == '' or not WREN_IDENT_RE.fullmatch(p):
            return False
    return True


def _is_numeric_ident(p: str) -> bool:
    return p.isdigit()


def _is_number_ident(p: str) -> bool:
    return bool(NUM_RE.fullmatch(p))


def _valid_wren_prerelease(s: str) -> bool:
    if s == '':
        return False
    parts = s.split('.')
    for p in parts:
        if p == '' or not WREN_IDENT_RE.fullmatch(p):
            return False
        if _is_numeric_ident(p):
            # numeric identifier must be a number (no leading zero unless 0)
            if not _is_number_ident(p):
                return False
    return True


def _valid_wren_dot_ids(s: str, allow_numeric_leading_zero=False) -> bool:
    return True


def _parse_heron(v: str):
    if not _valid_len(v):
        return None
    s = v
    epoch = 0
    if '!' in s:
        ep, rest = s.split('!', 1)
        if not NUM_RE.fullmatch(ep):
            return None
        epoch = int(ep)
        s = rest
    # split suffix: a|b|rc + number, or .postN or .devN
    suffix = (None, 0)  # (kind, num) kind None means final
    # find suffix
    m = re.fullmatch(r'([0-9]+(?:\.[0-9]+){0,4})((?:a|b|rc)(?:0|[1-9]\d{0,8})|(?:\.post|\.dev)(?:0|[1-9]\d{0,8}))?', s)
    if not m:
        return None
    rel_s = m.group(1)
    suf_s = m.group(2)
    rel_parts = rel_s.split('.')
    if len(rel_parts) < 1 or len(rel_parts) > 5:
        return None
    rel = []
    for p in rel_parts:
        if not NUM_RE.fullmatch(p):
            return None
        rel.append(int(p))
    if suf_s:
        if suf_s.startswith('.post'):
            suffix = ('post', int(suf_s[len('.post'):]))
        elif suf_s.startswith('.dev'):
            suffix = ('dev', int(suf_s[len('.dev'):]))
        elif suf_s.startswith('rc'):
            suffix = ('rc', int(suf_s[2:]))
        elif suf_s.startswith('a'):
            suffix = ('a', int(suf_s[1:]))
        elif suf_s.startswith('b'):
            suffix = ('b', int(suf_s[1:]))
        else:
            return None
    else:
        suffix = ('final', 0)
    return (epoch, tuple(rel), suffix)


def _parse_crane(v: str):
    if not _valid_len(v):
        return None
    s = v
    epoch = 0
    if ':' in s:
        ep, rest = s.split(':', 1)
        if not NUM_RE.fullmatch(ep):
            return None
        epoch = int(ep)
        s = rest
    # upstream-revision split: last '-'? but upstream may contain -? spec says "upstream part ... then optionally - and a revision"
    # upstream/revision chars: 0-9A-Za-z.+~ ; so '-' only as separator before revision
    if '-' in s:
        upstream, revision = s.rsplit('-', 1)
        if revision == '' or not _valid_crane_part(revision, allow_leading_digit=False):
            # revision can start with digit? chars allowed include digits; no "starts with digit" rule stated for revision, only upstream
            if not _valid_crane_part_any(revision):
                return None
    else:
        upstream, revision = s, '0'
    if not _valid_crane_upstream(upstream):
        return None
    if not _valid_crane_part_any(revision):
        return None
    # digit runs max 9 digits
    if not _crane_digit_runs_ok(upstream) or not _crane_digit_runs_ok(revision):
        return None
    return (epoch, upstream, revision)


def _valid_crane_upstream(s: str) -> bool:
    if s == '' or not s[0].isdigit():
        return False
    return bool(re.fullmatch(r'[0-9A-Za-z.+~]+', s))


def _valid_crane_part(s: str, allow_leading_digit=False) -> bool:
    return bool(re.fullmatch(r'[0-9A-Za-z.+~]+', s))


def _valid_crane_part_any(s: str) -> bool:
    return s != '' and bool(re.fullmatch(r'[0-9A-Za-z.+~]+', s))


def _crane_digit_runs_ok(s: str) -> bool:
    i = 0
    while i < len(s):
        if s[i].isdigit():
            j = i
            while j < len(s) and s[j].isdigit():
                j += 1
            if j - i > 9:
                return False
            i = j
        else:
            i += 1
    return True


def parse_version(ecosystem: str, s: Any):
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        return None
    if not _valid_len(s):
        return None
    if ecosystem == 'plain':
        return _parse_plain(s)
    if ecosystem == 'wren':
        return _parse_wren(s)
    if ecosystem == 'heron':
        return _parse_heron(s)
    if ecosystem == 'crane':
        return _parse_crane(s)
    return None


def is_valid_version(ecosystem: str, s: Any) -> bool:
    return parse_version(ecosystem, s) is not None


def _cmp_int(a: int, b: int) -> int:
    return (a > b) - (a < b)


def _cmp_plain(a: str, b: str) -> int:
    pa = _parse_plain(a); pb = _parse_plain(b)
    if pa is None or pb is None:
        raise ValueError('invalid plain version')
    return _cmp_int_tuple(pa, pb)


def _cmp_int_tuple(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    for x, y in zip(a, b):
        c = _cmp_int(x, y)
        if c:
            return c
    return _cmp_int(len(a), len(b))


def _cmp_wren(a: str, b: str) -> int:
    pa = _parse_wren(a); pb = _parse_wren(b)
    if pa is None or pb is None:
        raise ValueError('invalid wren version')
    (na, prea, _ba) = pa
    (nb, preb, _bb) = pb
    c = _cmp_int_tuple(na, nb)
    if c:
        return c
    # no prerelease is newer than prerelease
    if prea is None and preb is None:
        return 0
    if prea is None:
        return 1
    if preb is None:
        return -1
    # compare prerelease identifiers
    for i in range(max(len(prea), len(preb))):
        if i >= len(prea):
            return -1  # a shorter is older
        if i >= len(preb):
            return 1
        ia = prea[i]; ib = preb[i]
        a_num = _is_number_ident(ia)
        b_num = _is_number_ident(ib)
        if a_num and b_num:
            c = _cmp_int(int(ia), int(ib))
            if c: return c
        elif a_num != b_num:
            # numeric is newer than alphanumeric? Wait spec: "a numeric identifier is newer than an alphanumeric one"
            return 1 if a_num else -1
        else:
            if ia < ib: return -1
            if ia > ib: return 1
    return 0


def _cmp_heron(a: str, b: str) -> int:
    pa = _parse_heron(a); pb = _parse_heron(b)
    if pa is None or pb is None:
        raise ValueError('invalid heron version')
    ea, ra, sa = pa
    eb, rb, sb = pb
    c = _cmp_int(ea, eb)
    if c: return c
    # release component by component, shorter taken as followed by zeros
    n = max(len(ra), len(rb))
    for i in range(n):
        va = ra[i] if i < len(ra) else 0
        vb = rb[i] if i < len(rb) else 0
        c = _cmp_int(va, vb)
        if c: return c
    # suffix: .dev < a < b < rc < final < .post
    order = {'dev': 0, 'a': 1, 'b': 2, 'rc': 3, 'final': 4, 'post': 5}
    ka, na = sa
    kb, nb = sb
    c = _cmp_int(order[ka], order[kb])
    if c: return c
    return _cmp_int(na, nb)


def _crane_split(s: str) -> List[Tuple[str, str]]:
    # alternating non-digit, digit runs
    parts = []
    i = 0
    while i < len(s):
        # non-digit run
        j = i
        while j < len(s) and not s[j].isdigit():
            j += 1
        nd = s[i:j]
        k = j
        while k < len(s) and s[k].isdigit():
            k += 1
        dg = s[j:k]
        parts.append((nd, dg))
        i = k
        if i == j == i and i >= len(s):
            break
    if not parts:
        parts = [('', '')]
    return parts


def _cmp_crane_non_digit(a: str, b: str) -> int:
    # compare char by char. ~ is older than end of run, which is older than any letter; letters older than '.' older than '+'
    # letters compare as strings
    def key(ch: Optional[str]):
        if ch is None:
            return (1, '')  # end of run
        if ch == '~':
            return (0, '')
        if ch.isalpha():
            return (2, ch)  # letters compare as strings among themselves
        if ch == '.':
            return (3, '')
        if ch == '+':
            return (4, '')
        # digits shouldn't appear here
        return (2, ch)
    n = max(len(a), len(b))
    for i in range(n):
        ca = a[i] if i < len(a) else None
        cb = b[i] if i < len(b) else None
        if ca == cb:
            continue
        ka = key(ca); kb = key(cb)
        if ka[0] != kb[0]:
            return _cmp_int(ka[0], kb[0])
        # same class
        if ka[0] == 2:
            # letters compare as strings
            if ca < cb: return -1
            if ca > cb: return 1
        # for ~ end . + only one value each
    return 0


def _cmp_crane_part(a: str, b: str) -> int:
    pa = _crane_split(a)
    pb = _crane_split(b)
    n = max(len(pa), len(pb))
    for i in range(n):
        nda, dga = pa[i] if i < len(pa) else ('', '')
        ndb, dgb = pb[i] if i < len(pb) else ('', '')
        c = _cmp_crane_non_digit(nda, ndb)
        if c: return c
        # digit runs compare as numbers; empty run is 0
        ia = int(dga) if dga != '' else 0
        ib = int(dgb) if dgb != '' else 0
        c = _cmp_int(ia, ib)
        if c: return c
    return 0


def _cmp_crane(a: str, b: str) -> int:
    pa = _parse_crane(a); pb = _parse_crane(b)
    if pa is None or pb is None:
        raise ValueError('invalid crane version')
    ea, ua, ra = pa
    eb, ub, rb = pb
    c = _cmp_int(ea, eb)
    if c: return c
    c = _cmp_crane_part(ua, ub)
    if c: return c
    return _cmp_crane_part(ra, rb)


def cmp_version(ecosystem: str, a: str, b: str) -> int:
    if ecosystem == 'plain':
        return _cmp_plain(a, b)
    if ecosystem == 'wren':
        return _cmp_wren(a, b)
    if ecosystem == 'heron':
        return _cmp_heron(a, b)
    if ecosystem == 'crane':
        return _cmp_crane(a, b)
    raise ValueError('bad ecosystem')


def same_version(ecosystem: str, a: str, b: str) -> bool:
    return cmp_version(ecosystem, a, b) == 0


def version_in_range(ecosystem: str, v: str, r: dict) -> bool:
    intro = r.get("introduced")
    fixed = r.get("fixed")
    if intro is not None and cmp_version(ecosystem, v, intro) < 0:
        return False
    if fixed is not None and cmp_version(ecosystem, v, fixed) >= 0:
        return False
    return True


def validate_range(ecosystem: str, r: Any) -> bool:
    if not isinstance(r, dict):
        return False
    if set(r.keys()) != {"introduced", "fixed"}:
        return False
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and not is_valid_version(ecosystem, intro):
        return False
    if fixed is not None and not is_valid_version(ecosystem, fixed):
        return False
    if intro is not None and fixed is not None:
        if cmp_version(ecosystem, intro, fixed) >= 0:
            return False
    return True


def err(code: str, message: str):
    return {"error": {"code": code, "message": message}}


def ensure_keys(obj: Any, allowed: set, required: set = None):
    if not isinstance(obj, dict):
        return False
    keys = set(obj.keys())
    if required is None:
        required = set()
    if not required.issubset(keys):
        return False
    if not keys.issubset(allowed):
        return False
    return True
