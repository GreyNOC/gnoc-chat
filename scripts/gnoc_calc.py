"""gnoc_calc.py - exact arithmetic for gnoc chat: the `calc` tool, and the sums gnoc works out before the model does.

"what is the square root of 40275" read as a world-knowledge question, which gets the web tools only. Nothing there
can compute, so the lead searched the web, opened the same WolframAlpha page five times, looked up example.com's DNS
twelve times and ended the turn on a tool call written as text (2026-12-24). A model's own arithmetic is a guess
too, so the number comes from here.

Standard library only. An expression is parsed to a syntax tree and only the node types below are walked: no names
but the listed functions, constants, units and the values given, no attributes, no eval. Sizes and time are bounded,
so 9**9**9 is refused, not run. Units are gnoc_units.py; equations, calculus, statistics and matrices gnoc_maths.py.
"""
import ast
import math
import operator
import re
import threading
import time
from decimal import Decimal, localcontext
from fractions import Fraction

import gnoc_maths as M
import gnoc_stats as S
import gnoc_units as U

MAX_CHARS = 1000
MAX_SUM_CHARS = 300     # a message gnoc answers by itself; a longer one is the model's
MAX_DIGITS = 300
MAX_SECONDS = 3
MAX_TERMS = 200000
MAX_BITS = 20000        # about 6,000 digits: past that an exact integer is no answer anyone reads
MAX_DEPTH = 60


class CalcError(ValueError):
    pass


_clock = threading.local()


def tick():
    """Stops a calculation that has run past its time."""
    if time.monotonic() > getattr(_clock, "end", math.inf):
        raise CalcError(f"it takes longer than {MAX_SECONDS} seconds to work out")


def _exact(v):
    return isinstance(v, (int, Fraction)) and not isinstance(v, bool)


def _size(v):
    if isinstance(v, int):
        return v.bit_length()
    if isinstance(v, Fraction):
        return max(v.numerator.bit_length(), v.denominator.bit_length())
    if isinstance(v, U.Q):
        return _size(v.v)
    return 0


def _pow(a, b):
    if isinstance(b, Fraction) and b.denominator == 1:
        b = int(b)
    if _exact(a) and isinstance(b, int):
        if a == 0 and b < 0:
            raise CalcError("division by zero")
        if max(_size(a), 1) * abs(b) > MAX_BITS:
            raise CalcError("the result is too large")
        return Fraction(a) ** b if b < 0 else a ** b
    if _exact(a) and isinstance(b, Fraction) and b.denominator in (2, 3) and a >= 0 and abs(b.numerator) < 50:
        return _pow(_root(a, b.denominator), b.numerator)
    if a < 0 and not (isinstance(b, int) or float(b).is_integer()):
        raise CalcError("a fractional power of a negative number is not a real number")
    return float(a) ** float(b)


def _root(v, n):
    """The n-th root: exact when it is whole (sqrt(144) is 12, not 12.0), else a float."""
    if v < 0:
        if n % 2 == 0:
            raise CalcError(f"the square root of a negative number is not real (it is {fmt(_root(-v, n))}i)")
        return -_root(-v, n)
    if _exact(v):
        f = Fraction(v)
        parts = []
        for x in (f.numerator, f.denominator):
            r = math.isqrt(x) if n == 2 else round(x ** (1 / n)) if x.bit_length() < 1000 else 0
            if r ** n != x:
                break
            parts.append(r)
        else:
            return Fraction(*parts)
    return math.sqrt(v) if n == 2 else math.cbrt(v) if hasattr(math, "cbrt") else float(v) ** (1 / n)


def _whole(v, what):
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if not _exact(v) or Fraction(v).denominator != 1:
        raise CalcError(f"{what} needs a whole number")
    return int(v)


def _factorial(v):
    n = _whole(v, "factorial")
    if not 0 <= n <= 1500:
        raise CalcError("factorial takes 0 to 1500")
    return math.factorial(n)


def _int_fn(fn, name):
    return lambda *a: fn(*(_whole(x, name) for x in a))


def _round(v, places=0):
    n = _whole(places, "round")
    if abs(n) > 100:
        raise CalcError("round takes up to 100 places")
    return round(v, n) if n else round(v)


def _factor(v):
    """'360 = 2^3 * 3^2 * 5'."""
    n = _whole(v, "factor")
    if not 2 <= n < 10**24:
        raise CalcError("factor takes 2 to 10^24")
    found, todo = [], [n]
    while todo:
        n = todo.pop()
        p = next((p for p in _SMALL if n % p == 0), None)
        if p and p != n:
            found.append(p)
            todo.append(n // p)
        elif _prime(n):
            found.append(n)
        else:
            d, k = n, 0
            while d == n:       # Pollard's rho
                k, x, y, d = k + 1, 2, 2, 1
                while d == 1:
                    tick()
                    x = (x * x + k) % n
                    y = (y * y + k) % n
                    y = (y * y + k) % n
                    d = math.gcd(abs(x - y), n)
            todo += [d, n // d]
    return " * ".join(str(p) if found.count(p) == 1 else f"{p}^{found.count(p)}" for p in sorted(set(found)))


_SMALL = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)


def _prime(n):
    """Miller-Rabin with the first 13 primes, which is exact below 3.3 * 10^24."""
    if n < 2:
        return False
    for p in _SMALL:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in _SMALL:
        x = pow(a, d, n)
        if x not in (1, n - 1) and not any((x := x * x % n) == n - 1 for _ in range(r - 1)):
            return False
    return True


def _isprime(v):
    n = _whole(v, "isprime")
    if n >= 10**24:
        raise CalcError("isprime takes numbers below 10^24")
    return "yes, it is prime" if _prime(n) else "no, it is not prime"


def _choose(fn, name):
    def go(n, k):
        n, k = _whole(n, name), _whole(k, name)
        if not (0 <= n <= 5000 and k >= 0):
            raise CalcError(f"{name} takes 0 to 5000")
        return fn(n, k)
    return go


def _op(kind, a, b):
    """a <kind> b for numbers, quantities, lists (vectors) and the polynomials `solve` builds."""
    if isinstance(a, list) or isinstance(b, list):
        if isinstance(a, list) and isinstance(b, list):
            if kind not in (ast.Add, ast.Sub) or len(a) != len(b):
                raise CalcError("lists add and subtract at the same length; use dot, cross or matmul to multiply")
            return [_op(kind, x, y) for x, y in zip(a, b)]
        if isinstance(a, list) and kind in (ast.Mult, ast.Div):
            return [_op(kind, x, b) for x in a]
        if isinstance(b, list) and kind is ast.Mult:
            return [_op(kind, a, y) for y in b]
        raise CalcError("a list can only be multiplied or divided by a number")
    if isinstance(a, U.Q) or isinstance(b, U.Q):
        if kind is ast.Pow:
            if isinstance(b, U.Q):
                raise CalcError("an exponent cannot have a unit")
            p = Fraction(b).limit_denominator(1000)
            return U.make(_op(ast.Pow, a.v, b), [x * p for x in a.d])
        if kind in (ast.Mult, ast.Div):
            (av, ad), (bv, bd) = U.split(a), U.split(b)
            return U.make(_op(kind, av, bv), [x + y if kind is ast.Mult else x - y for x, y in zip(ad, bd)])
        av, bv, d = U.same(a, b, {ast.Add: "added", ast.Sub: "subtracted"}.get(kind, "divided that way"))
        v = _op(kind, av, bv)
        return v if kind is ast.FloorDiv else U.make(v, d)
    v = _BIN[kind](a, b)
    if isinstance(v, complex) or (isinstance(v, float) and not math.isfinite(v)):
        raise CalcError("the result is not a finite real number")
    if isinstance(v, Fraction) and _size(v) > 4000:
        return float(v)         # 1 + 1/2 + 1/3 ...: nobody reads a 1,200-digit fraction
    if _size(v) > MAX_BITS:
        raise CalcError("the result is too large")
    return v


def _fn_root(v, n):
    if isinstance(v, U.Q):
        return U.make(_root(v.v, n), [x / n for x in v.d])
    return _root(v, n)


def _pick(fn, name):
    def go(*a):
        a = M._flat(a)
        d = U.split(a[0])[1]
        return U.make(fn(U.same(x, a[0])[0] for x in a), d)
    return go


# these know about units; every other function takes plain numbers only
_UNIT_FUNCS = {
    "sqrt": lambda v: _fn_root(v, 2), "cbrt": lambda v: _fn_root(v, 3), "min": _pick(min, "min"),
    "max": _pick(max, "max"), "abs": lambda v: U.make(abs(U.split(v)[0]), U.split(v)[1]),
    "hypot": lambda *a: _fn_root(M._dot(list(a), list(a)), 2), **M.FUNCS, **S.FUNCS,
}
FUNCS = {
    "factorial": _factorial, "round": _round, "floor": math.floor, "ceil": math.ceil,
    "gcd": _int_fn(math.gcd, "gcd"), "lcm": _int_fn(math.lcm, "lcm"), "ln": math.log,
    "log": lambda v, base=10: math.log10(v) if base == 10 else math.log(v, base), "log2": math.log2,
    "log10": math.log10, "exp": math.exp, "sin": math.sin, "cos": math.cos, "tan": math.tan, "asin": math.asin,
    "acos": math.acos, "atan": math.atan, "atan2": math.atan2, "sinh": math.sinh, "cosh": math.cosh,
    "tanh": math.tanh, "radians": math.radians, "degrees": math.degrees, "erf": math.erf, "gamma": math.gamma,
    "comb": _choose(math.comb, "comb"), "ncr": _choose(math.comb, "ncr"),
    "npr": _choose(math.perm, "npr"), "perm": _choose(math.perm, "perm"), "isprime": _isprime, "factor": _factor,
}
_SERIES = ("sum", "prod", "product")
CONSTS = {"pi": math.pi, "e": math.e, "tau": math.tau}
_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Mod: operator.mod,
        ast.FloorDiv: operator.floordiv,
        ast.Pow: lambda a, b: a ** b if isinstance(a, M.Poly) or isinstance(b, M.Poly) else _pow(a, b),
        ast.Div: lambda a, b: Fraction(a) / Fraction(b) if _exact(a) and _exact(b) else a / b}


def is_const(name):
    return name in CONSTS or name.lower() in ("pi", "tau")


def _is_func(name):
    n = name.lower()
    return n in FUNCS or n in _UNIT_FUNCS or n in _SERIES


def _series(node, env, depth):
    """sum(k^2, k, 1, 100): the terms from the first whole number to the last, both included."""
    add = node.func.id.lower() == "sum"
    if len(node.args) != 4 or not isinstance(node.args[1], ast.Name):
        vals = M._flat([_walk(a, env, depth + 1) for a in node.args])
    else:
        body, var = node.args[0], node.args[1].id
        lo, hi = (_whole(_walk(a, env, depth + 1), node.func.id) for a in node.args[2:])
        if not 0 <= hi - lo < MAX_TERMS:
            raise CalcError(f"{node.func.id} runs over 1 to {MAX_TERMS} terms, lowest first")
        vals = (_walk(body, dict(env, **{var: k}), depth + 1) for k in range(lo, hi + 1))
    out = None
    for v in vals:
        out = v if out is None else _op(ast.Add if add else ast.Mult, out, v)
    return out


def _walk(node, env, depth=0):
    if depth > MAX_DEPTH:
        raise CalcError("too deeply nested")
    tick()
    if isinstance(node, ast.Constant) and _exact(node.value):       # _parse has made every number exact
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        v = _walk(node.operand, env, depth + 1)
        return _op(ast.Mult, -1, v) if isinstance(node.op, ast.USub) else v
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN:
        return _op(type(node.op), _walk(node.left, env, depth + 1), _walk(node.right, env, depth + 1))
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_walk(x, env, depth + 1) for x in node.elts]
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        if is_const(node.id):
            return CONSTS[node.id if node.id in CONSTS else node.id.lower()]
        q = U.make(*U.unit(node.id[4:])) if node.id.startswith("__u_") else U.lookup(node.id)
        if q is None:
            raise CalcError(f"no value for {node.id[:40]!r}: not a unit, constant or function I know. Give it one, e.g. "
                            f"'... where {node.id[:20]} = 5'")
        return q
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and _is_func(node.func.id) \
            and not node.keywords:
        name = node.func.id.lower()
        if name in _SERIES:
            return _series(node, env, depth)
        args = [_walk(a, env, depth + 1) for a in node.args]
        if name in _UNIT_FUNCS:
            v = _UNIT_FUNCS[name](*args)
        elif any(isinstance(a, (U.Q, list)) for a in args):
            raise CalcError(f"{name} takes plain numbers, without a unit")
        else:
            v = FUNCS[name](*args)
        if isinstance(v, float) and not math.isfinite(v):
            raise CalcError("the result is not a finite real number")
        if _size(v) > MAX_BITS:
            raise CalcError("the result is too large")
        return v
    raise CalcError("only numbers, units, + - * / // % ** ( ) [ ] and these functions are understood: "
                    + ", ".join(sorted({*FUNCS, *_UNIT_FUNCS, *_SERIES})))


# ---------------------------------------------------------------- reading what was typed
_TOKEN = re.compile(r"\s*((?:0x[0-9a-fA-F]+\b|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)|[^\W\d]\w*|\*\*|//|.)", re.S)


def _spell(src, env, variables, values):
    """Typed maths as a Python expression: 2x is 2*x, and a number with its unit is one bracket, so 10 m / 2 s is
    (10*m)/(2*s). A name that was given a value is that value, except right after a number inside a value ('v = 3 m/s'
    when m has one too)."""
    tok = _TOKEN.findall(src.strip())
    own = set(env) | set(re.findall(r",\s*([A-Za-z]\w*)\s*,", src))

    def isnum(i):
        return i < len(tok) and (tok[i][0].isdigit() or (tok[i][0] == "." and len(tok[i]) > 1))

    def isname(i):
        return i < len(tok) and (tok[i][0].isalpha() or tok[i][0] == "_")

    def isunit(i):
        return not variables and isname(i) and (values or tok[i] not in own) and tok[i:i + 1] != ["e"] \
            and U.unit(tok[i]) is not None and tok[i + 1:i + 2] != ["("]

    def power(i):
        """The end of an optional **n after a unit."""
        if tok[i:i + 1] != ["**"]:
            return i
        j = i + 1 + (tok[i + 1:i + 2] in (["-"], ["+"]))
        return j + 1 if isnum(j) else i

    def units(i):
        """(text, end) of the unit expression that starts at i."""
        j = power(i + 1)
        out = "__u_" + "".join(tok[i:j])
        while j < len(tok):
            if tok[j] in "*/" and isunit(j + 1):
                k = power(j + 2)
                out += tok[j] + "__u_" + "".join(tok[j + 1:k])
            elif tok[j] == "/" and tok[j + 1:j + 2] == ["("] and isunit(j + 2):
                inner, k = units(j + 2)
                if tok[k:k + 1] != [")"]:
                    break
                out, k = out + f"/({inner})", k + 1
            elif isunit(j):
                k = power(j + 1)
                out += "*__u_" + "".join(tok[j:k])
            else:
                break
            j = k
        return out, j

    def amount(i):
        """(text, end) of a number with a unit at i, else None: 5 kg, 1/2 kg, 10**8 m/s."""
        if not isnum(i):
            return None
        for j in (i + 3 if tok[i + 1:i + 2] == ["/"] and isnum(i + 2) and len(tok[i] + tok[i + 2]) <= 3 else i + 1,
                  power(i + 1), i + 1):
            if isunit(j):
                u, end = units(j)
                return f"({''.join(tok[i:j])}*{u})", end
        return None
    out, i = [], 0
    while i < len(tok):
        prev = out[-1] if out else ""
        if prev and (prev[-1].isalnum() or prev[-1] in "_)]") and (isnum(i) or isname(i) or tok[i] == "(") \
                and not (tok[i] == "(" and _is_func(prev)):
            if isnum(i) and re.fullmatch(r"[\d.]+", prev):
                raise CalcError(f"there is nothing between {prev} and {tok[i]}")
            out.append("*")
        got = None if prev == "**" else amount(i)
        if got:
            text, i = got
            parts = [text]
            while (more := amount(i)):      # 5 ft 11 in
                parts.append(more[0])
                i = more[1]
            out.append("(" + "+".join(parts) + ")" if len(parts) > 1 else text)
        else:
            out.append(tok[i])
            i += 1
    return "".join(out)


def _parse(text, env, variables=False, values=False):
    src = normalise(_degrees(str(text or "")), times="x" not in env and not variables)
    if not src:
        raise CalcError("nothing to compute")
    src = _spell(src, env, variables, values)
    try:
        tree = ast.parse(src, mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise CalcError(f"{str(text).strip()[:60]!r} is not an arithmetic expression") from None
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and type(n.value) is float:
            # the digits as typed: 0.1 + 0.2 is 0.3 here
            d = Decimal((ast.get_source_segment(src, n) or repr(n.value)).replace("_", ""))
            if abs(d.adjusted()) > 300:
                raise CalcError("that number is too large or too small")
            n.value = Fraction(d)
    return tree, None


class _Run:
    """What gnoc_maths calls back into."""
    parse = staticmethod(_parse)

    @staticmethod
    def walk(tree, _src, env):
        return _walk(tree, env)

    @staticmethod
    def value(text, env):
        return _walk(_parse(text, env, values=True)[0], env)


# "15% of 80" and "20% off 50"; a % before a number or a bracket stays the remainder operator
_PCT_OF = re.compile(r"(\d+(?:\.\d+)?|\.\d+)\s*%\s*of\b", re.I)
_PCT_OFF = re.compile(r"(\d+(?:\.\d+)?|\.\d+)\s*%\s*off(?:\s+of)?\b", re.I)
_PCT = re.compile(r"(\d+(?:\.\d+)?|\.\d+)\s*%(?!\s*[\w(.])")


def _commas(t):
    """1,234.5 as 1234.5, but not the two arguments of max(100,200) or the items of [1,200]."""
    inside, out = [], ""
    for i, ch in enumerate(t):
        if ch in "([":
            inside.append(ch == "[" or t[i - 1:i].isalnum())
        elif ch in ")]" and inside:
            inside.pop()
        if ch == "," and not any(inside) and re.search(r"(?<![\w.])\d{1,3}(?:,\d{3})*$", t[:i]) \
                and re.match(r",\d{3}(?!\d)", t[i:]):
            continue
        out += ch
    return out


def normalise(expr, times=True):
    """The usual ways of typing arithmetic (2x3, 6÷2, 2^10, 1,234, 15% of 80, 5!) as one expression. times=False when
    x is a variable, not a multiplication sign."""
    t = str(expr or "").strip()
    for a, b in (("×", "*"), ("·", "*"), ("÷", "/"), ("−", "-"), ("–", "-"), ("^", "**"), ("π", " pi "),
                 ("²", "**2"), ("³", "**3")):
        t = t.replace(a, b)
    t = re.sub(r"√\s*(\d+(?:\.\d+)?)", r"sqrt(\1)", t).replace("√", "sqrt")
    t = _commas(t)
    if times:
        t = re.sub(r"(?<=[\d)])(?<!\b0)\s*[xX]\s*(?=[\d(.]|sqrt|-\d)", "*", t)
    t = re.sub(r"(?<=[\d)])\s+mod(?:ulo)?\s+(?=[\d(])", " % ", t, flags=re.I)
    t = _PCT_OFF.sub(r"(1-\1/100)*", t)
    t = _PCT_OF.sub(r"(\1/100)*", t)
    t = _PCT.sub(r"(\1/100)", t)
    return re.sub(r"(?<![\w.])(\d+|[A-Za-z])\s*!(?!=)", r"factorial(\1)", t)


_N = r"(?:\d+(?:\.\d+)?|\.\d+)"
_UNIT_WORDS = (
    (r"\s+per\s+", "/"), (r"\b(?:square|sq\.?)\s+(?!root\b|rt\b)([a-z]+)", r"\1^2"), (r"\bcubic\s+([a-z]+)", r"\1^3"),
    # "5 in" is inches unless the word that follows makes it "5 in <something>"
    (r"(?<=\d)\s*in\b(?=\s*(?:$|[-+*/^),]|(?:to|in|into|as)\s))", " inch"), (r"(?<=/)in\b", "inch"),
)


def _words(t):
    for pat, to in _UNIT_WORDS:
        t = re.sub(pat, to, t, flags=re.I)
    return t


def _degrees(t):
    """25 °C in a formula is 298.15 K; a lone ° is an angle."""
    for unit, rule in (("C", "({}+273.15)"), ("F", "(({}-32)*5/9+273.15)")):
        t = re.sub(r"((?:^|[-+*/(,=])\s*-\s*)?(" + _N + r")\s*(?:°|deg)\s?" + unit + r"\b",
                   lambda m, r=rule: (m.group(1).rstrip()[:-1] if m.group(1) else "")
                   + r.format(("-" if m.group(1) else "") + m.group(2)).join(("(", "*1 K)")), t)
    return t.replace("°", " deg")


_TWICE = re.compile(r"\d\s*(?:[KMGTP]i?)?B\)?\s*[*×x]\s*8\b(?!\.)|(?<![\d.])8\s*[*×x]\s*\(?\d[\d.]*\s*(?:[KMGTP]i?)?B\b")


def compute(text):
    """(value, unit asked for or None) of anything the calculator understands; the value is text for an equation."""
    t = str(text or "").strip().rstrip("?").strip()
    if len(t) > MAX_CHARS:
        raise CalcError(f"longer than {MAX_CHARS} characters")
    if any(len(run) > MAX_DIGITS for run in re.findall(r"\d+", t)):
        raise CalcError("that number is too long")
    if not t:
        raise CalcError("nothing to compute")
    if _TWICE.search(t) and re.search(r"\d\s*[KMGTP]?(?:bps|b/s|bit/s)\b", t):
        raise CalcError("B is bytes and b is bits, and the units carry the 8 already: leave '* 8' out")
    _clock.end = time.monotonic() + MAX_SECONDS
    try:
        got = _compute(_words(_commas(t)))
    except CalcError:
        raise
    except U.UnitError as e:
        raise CalcError(str(e)) from None
    except ZeroDivisionError:
        raise CalcError("division by zero") from None
    except OverflowError:
        raise CalcError("the result is too large") from None
    except (ArithmeticError, ValueError, TypeError, AttributeError, RecursionError, MemoryError) as e:
        raise CalcError(str(e) or type(e).__name__) from None
    finally:
        _clock.end = math.inf
    v = got[0]
    if isinstance(v, Fraction) and v.denominator == 1:
        v = int(v)
    return v, got[1]


def _compute(t):
    run = _Run
    t = re.sub(r"\blambda\b", "lambda_", t)
    m = re.search(r"\s(?:where|with|given|when)\s+(?=[A-Za-z_]\w*\s*=).*?(\s+(?:to|in)\s+(\S+))$", t, re.I | re.S)
    if m and all(U.unit(w) for w in re.findall(r"[^\W\d]+", m.group(2)) or ["?"]):
        # "... where m = 2 kg, v = 3 m/s to kJ": the unit asked for, not a part of the last value
        t = t[:m.start()] + " to " + m.group(2) + t[m.start():m.start(1)]
    m = re.match(r"(?:the\s+)?formulas?\b\s*:?\s*", t, re.I)
    if m:
        import gnoc_formulas as F
        if re.match(r"(?:save|define|add|create|new)\s[^:]*:", t[m.end():], re.I):
            return F.ask(t[m.end():], {}, run), None
        words, env = M.where(t[m.end():], run)
        return F.ask(words, env, run), None
    m = re.match(r"(?:please\s+)?(?:solve|rearrange|make\s+(?P<x>[A-Za-z_]\w*)\s+the subject of)\s*:?\s+", t, re.I)
    if m and m.group("x"):
        t += f" for {m.group('x')}"
    expr, env = M.where(t[m.end():] if m else t, run)
    if not m or re.match(r"solve\s*\(", t, re.I):
        said = S.command(t[:len(t) - len(t[m.end():]) + len(expr)] if m else expr, env, run)     # solve(x^2 = 4, x)
        if said is not None:
            return said, None
    if m:
        return M.solve(expr, env, run), None
    expr = re.sub(r"^(?:convert|calculate|compute|evaluate)\s+", "", expr.strip(), flags=re.I)
    v = M.calculus(expr, env, run)
    if v is not None:
        return v, None
    got = M.convert(expr, env, run)
    if got:
        return got
    if "=" in expr:
        name = re.match(r"([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$", expr)
        if name and "=" not in name.group(2) and name.group(1) not in env \
                and name.group(1) not in M._names(_parse(name.group(2), env)[0]) and (env or not re.search(
                    r"[A-Za-z]", re.sub(r"[A-Za-z]\w*\(", "", name.group(2)))):
            expr = name.group(2)        # F = m*a where ...: the right side is the question
        else:
            return M.solve(expr, env, run), None
    return _walk(_parse(expr, env)[0], env), None


def evaluate(expr):
    """The value of an arithmetic expression: int or Fraction when exact, else float (or a quantity, a list, text for
    an equation). CalcError says why not."""
    return compute(expr)[0]


def _places(f):
    """Decimal places of a fraction that ends (3/8 -> 3), or None when it repeats."""
    d, n = f.denominator, 0
    while d % 10 == 0:
        d, n = d // 10, n + 1
    while d % 2 == 0:
        d, n = d // 2, n + 1
    while d % 5 == 0:
        d, n = d // 5, n + 1
    return n if d == 1 else None


def fmt(v):
    """How a value is written: exact when it can be, else 12 significant digits."""
    if isinstance(v, str):
        return v
    if isinstance(v, U.Q):
        n = v.v
        return f"{fmt(int(n) if isinstance(n, Fraction) and n.denominator == 1 else n)} {U.name(v.d)}"
    if isinstance(v, list):
        return "[" + ", ".join(fmt(x) if isinstance(x, (list, U.Q)) else M._num(x) for x in v) + "]"
    if isinstance(v, int):
        with localcontext() as c:       # str(int) refuses past 4,300 digits on newer Pythons
            c.prec = MAX_BITS
            return str(Decimal(v))
    if isinstance(v, Fraction):
        n = _places(v)
        with localcontext() as c:
            c.prec = 60 if n is not None and n <= 20 else 12
            d = Decimal(v.numerator) / Decimal(v.denominator)
        s = format(d, "f") if -7 < d.adjusted() < 21 else str(d)
        return s.rstrip("0").rstrip(".") if "." in s and "E" not in s else s
    return format(v, ".12g")


def is_exact(v):
    if isinstance(v, U.Q):
        return is_exact(v.v)
    if isinstance(v, list):
        return all(is_exact(x) for x in v)
    return isinstance(v, int) or (isinstance(v, Fraction) and (_places(v) or 0) <= 20 and _places(v) is not None)


def _said(text, v, unit):
    if isinstance(v, str):
        return v if re.match(r"(?:the\s+)?formula", text, re.I) else f"{text}: {v}"
    if "=" in text:             # "... where v = 3 m/s = 9 J" would read as one long equation
        return f"{text}: {'' if is_exact(v) else '≈ '}{fmt(v)}" + (f" {unit}" if unit else "")
    return f"{text} {'=' if is_exact(v) else '≈'} {fmt(v)}" + (f" {unit}" if unit else "")


def _in_his_unit(text, v):
    """' = 10 L' after 0.01 m^3 when the values were given in litres, else ''."""
    if not isinstance(v, U.Q):
        return ""
    for word in _QUANTITY.findall(text):
        got = U.unit(word) if word.isalpha() else None
        if got and got[1] == v.d and got[0] != 1:
            n = _op(ast.Div, v.v, got[0])
            return f" {'=' if is_exact(n) else '≈'} {fmt(n)} {word}"
    return ""


_TRIG = re.compile(r"\b(?:sin|cos|tan)\(([^()]*)\)", re.I)


def line(expr):
    """'sqrt(40275) ≈ 200.686322403': the expression and its value on one line."""
    t = str(expr or "").strip()
    v, unit = compute(expr)
    out = _said(t, v, unit) + ("" if unit else _in_his_unit(t, v))
    if any(re.fullmatch(r"\s*-?\d+(?:\.\d+)?\s*", a) and float(a) for a in _TRIG.findall(t)):
        out += "  (the angle was taken in radians; write sin(30 deg) for degrees)"
    if re.search(r"\d\s*(?:°|deg)\s?[CF]\b", t) and not M._TEMP_RE.fullmatch(t):
        out += "  (°C and °F were taken as temperatures, not as differences)"
    return out


# ---------------------------------------------------------------- a message that IS arithmetic
_OPENER = re.compile(r"^(?:(?:hey|hi|ok(?:ay)?|so|and|now|please|quick(?: question)?|gnoc|can you|could you|tell me|"
                     r"give me)[\s,:]+)*(?:what(?:'s|’s|s| is| are| does)|how much (?:is|are)|calculate|compute|"
                     r"evaluate|solve|work out|find)?\s*(?:the (?:value|result|answer) (?:of|to)\s+)?", re.I)
_NUM = r"(\d+(?:\.\d+)?)"
_WORDS = (
    (r"\b(?:the\s+)?cube root\s+(?:of\s+)?" + _NUM, r"cbrt(\1)"),
    (r"\b(?:the\s+)?(?:square root|sq\.? ?rt|sqrt|root)\s+(?:of\s+)?" + _NUM, r"sqrt(\1)"),
    (r"\b(?:the\s+)?(?:square root|sqrt)\s+(?:of\s+)?(?=\()", "sqrt"),
    (r"\b(?:the\s+)?cube root\s+(?:of\s+)?(?=\()", "cbrt"),
    (r"\b(?:the\s+)?factorial of\s+(\d+)", r"factorial(\1)"), (_NUM + r"\s+factorial\b", r"factorial(\1)"),
    (_NUM + r"\s+squared\b", r"(\1**2)"), (_NUM + r"\s+cubed\b", r"(\1**3)"),
    (r"\b(?:raised )?to the power (?:of )?", "**"), (r"\bmultiplied by\b|\btimes\b", "*"),
    (r"\bdivided by\b", "/"), (r"\bplus\b", "+"), (r"\bminus\b", "-"), (r"\bmod(?:ulo)?\b", "%"),
    (r"\bper ?cent\b", "%"),
)
# what the text may hold once the words above are gone
_ONLY_MATH = re.compile(r"(?:[\d\s.+\-*/%()]|sqrt|cbrt|factorial|\bpi\b)+", re.I)
# 24/7, 9/11, 50/50, 7-11, 2026-12-24, 12/25/2026, 555-1234: a name, a date or a phone number as often as a sum
_NOT_A_SUM = re.compile(r"\d{1,2}[/-]\d{1,2}|\d{1,4}([/.-])\d{1,2}\1\d{1,4}|[\d\s()+-]*\d{3}[\s-]\d{4}")


def _asked(text):
    """The message without its opener, its question mark and a trailing '='."""
    t = _OPENER.sub("", str(text or "").strip(), count=1).strip()
    if not re.search(r"\d\s*!$", t):      # 5! keeps its !
        t = re.sub(r"\s*(?:please|equals?(?: to)?|[.!]+)\s*$", "", t.rstrip("?= "), flags=re.I)
    return t.rstrip("?= ")


def sum_in(text):
    """The expression a message asks for when the message is nothing but arithmetic, else None. Anything with a word
    this does not know ("what is 2x4 lumber") is left to the model, which has the calc tool."""
    t = str(text or "").strip()
    if not t or len(t) > MAX_SUM_CHARS or "\n" in t or not re.search(r"\d|\bpi\b", t):
        return None
    t = _asked(t)
    if _NOT_A_SUM.fullmatch(t):
        return None
    t = _commas(t)
    for pat, to in _WORDS:
        t = re.sub(pat, to, t, flags=re.I)
    t = re.sub(r"\s+", " ", normalise(t)).strip()
    if not _ONLY_MATH.fullmatch(t) or not re.search(r"[+*/%]|\d\s*-|\)\s*-|sqrt|cbrt|factorial", t):
        return None
    return t


_CONVERT = re.compile(r"(?:convert\s+)?-?[\d.,]+\s*[^\W\d].*\s(?:to|in|into|as)\s.+|how many\s.+", re.I)
_CALCULUS = re.compile(r"(?:the\s+)?(?:definite\s+)?(?:integral|integrate|(?:second\s+)?derivative|differentiate)\b", re.I)
# a year is 365 or 365.25 days and a KB 1000 or 1024 bytes, by who is asking: the model's to say
_BY_CONVENTION = re.compile(r"\b(?:y(?:ea)?rs?|months?|\w*bytes?|[kmgtp]i?b)\b", re.I)


def _more(text):
    """A unit conversion, an equation, a definite integral or a derivative at a point, asked for on its own."""
    t = str(text or "").strip()
    if not t or len(t) > MAX_SUM_CHARS or "\n" in t:
        return None
    solve = re.match(r"(?:(?:please|can you|could you)\s+)*((?:solve|rearrange)\s.*=.*)", t, re.I)
    ask = solve.group(1).rstrip("?. ") if solve else _asked(t)
    if not solve:
        if _BY_CONVENTION.search(ask) or not (_CONVERT.fullmatch(ask) or _CALCULUS.match(ask)):
            return None
    v, unit = compute(ask)
    if isinstance(v, str) and solve and not re.match(r"[A-Za-z_]\w* [=≈] ", v):
        return None     # no answer to hand over: the model says what is wrong with it
    return _said(ask, v, unit)


def answer_for(text):
    """'the square root of 40275 ≈ 200.686322404' when the message is a sum that can be worked out, else None.
    Never raises."""
    try:
        expr = sum_in(text)
        if not expr:
            return _more(text)
        v = evaluate(expr)
    except CalcError:
        return None
    out = _said(_asked(text), v, None)
    return out if len(out) <= 2000 else None


def t_calc(ctx, expression):
    """The `calc` tool."""
    try:
        return line(expression)
    except CalcError as e:
        return (f"refused: {e}. Give one expression, e.g. sqrt(40275), 1/2*m*v^2 where m = 2 kg, v = 3 m/s, "
                "100 km/h to mph, solve x^2 - 5x + 6 = 0, or integral of x^2 from 0 to 3.")


# ---------------------------------------------------------------- sums written in an answer
_SHOWN = re.compile(r"^\s*(?:≈|~|about\s+)?\s*\$?\s*(-?\d[\d,]*(?:\.\d+)?)(?:\s*(?:[x×*]\s*10\s*\^\s*([+-]?\d+)|[eE]([+-]?\d+)))?"
                    r"\s*(%|[^\W\d_][\w/^·*²³]*)?")
_SUPER = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹⁻", "0123456789-")


def _plain(s):
    """A line of an answer with its markdown and LaTeX read as a sum."""
    s = re.sub(r"\\d?frac\{([^{}]*)\}\{([^{}]*)\}", r"((\1)/(\2))", s)
    s = re.sub(r"\\sqrt\{([^{}]*)\}", r"sqrt(\1)", s)
    s = re.sub(r"\\(?:text|mathrm)\{([^{}]*)\}", r" \1", s)
    s = re.sub(r"\\(?:times|cdot)", "*", s).replace("\\approx", "≈").replace("\\,", " ").replace("\\ln", "ln")
    s = re.sub(r"\*\*(?=\S)(.+?)(?<=\S)\*\*", r"\1", s)
    s = re.sub(r"([⁰¹²³⁴⁵⁶⁷⁸⁹⁻]+)", lambda m: "^" + m.group(1).translate(_SUPER), s)
    return s.replace("$", "").replace("`", "")


def wrong_sums(answer, most=3):
    """Sums an answer writes out with a result that is not theirs: [(as written, worked out)]. "0.5 * 1.225 *
    (120/3.6)^2 * 0.3 * 2.2 = 1463.2 N" is 449 (2026-12-24, the user's own model). Only plain numbers are judged, and a
    result that is right in another unit (a power of ten, 60, 3.6 ...) passes: that is a conversion. Never raises."""
    out = []
    text = re.sub(r"```.*?(?:```|\Z)", "", str(answer or "")[:20000], flags=re.S)     # code is not a sum
    for row in text.splitlines()[:400]:
        if not re.search(r"[=≈]", row) or not re.search(r"\d", row) or _OTHER_SUMS.search(row):
            continue
        parts = re.split(r"(?<![<>!=:])[=≈](?!=)", _plain(row))
        for a, b in zip(parts, parts[1:]):
            m = _SHOWN.match(b)
            a = re.split(r"(?:[:;]|,\s|\.\s|\bis\b|\bso\b|\bthen\b)", a, flags=re.I)[-1].strip(" \t-•|>")
            rest = b[m.end():] if m else ""
            if not m or len(a) > 200 or re.match(r"\s*[+*/^×÷(!-]", rest) or not _WRITTEN.fullmatch(a) \
                    or not re.search(r"\d\s*[)!]*\s*(?:[+*/^×÷]|\s-\s)|[a-z]\(", a, re.I) or _NOT_A_SUM.fullmatch(a):
                continue
            try:
                v = evaluate(a)
                if isinstance(v, (str, list, tuple, bool)) or isinstance(v, M.U.Q):
                    continue
                true = float(v)
                said = float(m.group(1).replace(",", "")) * 10.0 ** int(m.group(2) or m.group(3) or 0)
            except (CalcError, ValueError, OverflowError, TypeError):
                continue
            digits = len((m.group(1).split(".") + [""])[1])
            if _agrees(true, said, 0.51 * 10.0 ** (int(m.group(2) or m.group(3) or 0) - digits), m.group(4)):
                continue
            out.append((f"{a} = {b[:m.end()].strip()}", f"{a} {'=' if is_exact(v) else '≈'} {fmt(v)}"))
            if len(out) >= most:
                return out
    return out


_OTHER_SUMS = re.compile(r"\b(?:binary|hex\w*|octal|base|mod(?:ulo)?|integer division|remainder|wrong|not|isn't)\b", re.I)
_WRITTEN = re.compile(r"(?:[\d\s.,+\-*/^()×÷·!]|sqrt|cbrt|ln|log10|log2|exp|\bpi\b|π|√)+")


def _agrees(true, said, slack, unit):
    if abs(true - said) <= max(slack, 0.005 * abs(true)):       # rounded on the way: near enough
        return True
    if not unit or not said or not true:
        return False
    if unit == "%":
        return abs(true * 100 - said) <= max(slack, 0.5 * abs(true))
    if M.U.unit(re.split(r"[/^·*²³]", unit)[0]) is None or (said < 0) != (true < 0):
        return False
    r = said / true
    byte = re.fullmatch(r"[KMGTP]?i?(?:B|b|bps)|\w*bytes?|\w*bits?", unit)
    for f in (1, 60, 3600, 86400, 3.6, 180 / math.pi) + ((8, 1024, 1024 ** 2, 1024 ** 3) if byte else ()):
        for q in (r * f, r / f):
            p = round(math.log10(q))
            if (f != 1 or p) and (p == 0 or f == 1 and (p % 3 == 0 or abs(p) < 3)) \
                    and abs(q / 10.0 ** p - 1) < max(0.005, slack / abs(said)):
                return True
    return False


_QUANTITY = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?:e[+-]?\d+)?\s?([^\W\d_°][\w/^²³]*|°[CF]|%)")
_HOW_MUCH = re.compile(r"\bhow\s+(?:long|fast|far|much|many|high|tall|deep|heavy|big|large|hot|cold|strong|hard|soon)\b|"
                       r"\bwhat(?:'s|’s|\s+is|\s+are|\s+would|\s+will)?\b|\b(?:calculate|compute|work out|find|determine)\b",
                       re.I)


def gives_quantities(text):
    """True for a problem to work out: it asks for an amount and gives two or more numbers with units."""
    t = str(text or "")
    if len(t) > 3000 or not _HOW_MUCH.search(t):
        return False
    units = [u for u in _QUANTITY.findall(t) if u in ("%", "°C", "°F")
             or M.U.unit(re.split(r"[/^²³]", u)[0]) is not None and u.lower() not in ("a", "in", "at", "as")]
    return len(units) >= 2


SAID_SAVED = re.compile(r"\bformula\b[^.\n]{0,60}\b(?:saved|stored|added)\b|\b(?:saved|stored|added)\b[^.\n]{0,40}\bformula", re.I)


def saved_one(msgs):
    """True when a calc call among these messages saved a formula."""
    return any(m.get("role") == "tool" and re.match(r"\s*saved \S", str(m.get("content") or "")) for m in msgs)
SAVES = re.compile(r"\b(?:save|keep|store|remember|add)\b", re.I)
