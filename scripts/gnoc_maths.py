"""gnoc_maths.py - what gnoc_calc does beyond one expression: values by name, unit conversion, equations, calculus.

    5 kg * 9.81 m/s^2                       100 km/h to m/s                    72 F to C
    1/2*m*v^2 where m = 2 kg, v = 3 m/s     solve x^2 - 5x + 6 = 0             solve x + y = 5, x - y = 1
    integral of x^2 from 0 to 3             derivative of sin(x) at x = 0      sum(k^2, k, 1, 100)

Equations: a polynomial gives every root (exact when rational); a linear system is solved exactly; anything else is a
numeric search over a stated range, and the answer says so. Integrals and derivatives are numeric, checked against a
finer pass, and refused when the two disagree. Standard library only, bounded in time by gnoc_calc.
"""
import ast
import math
import re
from fractions import Fraction

import gnoc_symbols as X
import gnoc_units as U

MAX_DEGREE = 24
SEARCH = 1000


def _calc():
    import gnoc_calc
    return gnoc_calc


class Poly:
    """A polynomial in one variable, lowest power first, exact coefficients. Raises TypeError for anything else, which
    is how `solve` learns that an equation is not a polynomial."""
    __slots__ = ("c",)

    def __init__(self, c):
        c = [Fraction(x) for x in c]
        while len(c) > 1 and c[-1] == 0:
            c.pop()
        if len(c) > MAX_DEGREE + 1:
            raise TypeError("degree too high")
        if any(_calc()._size(x) > 20000 for x in c):
            raise _calc().CalcError("the numbers are too large")
        self.c = c

    @staticmethod
    def of(x):
        if isinstance(x, Poly):
            return x
        if isinstance(x, (int, Fraction)):
            return Poly([x])
        raise TypeError("not exact")

    def __add__(self, o):
        a, b = self.c, Poly.of(o).c
        n = max(len(a), len(b))
        return Poly([(a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) for i in range(n)])

    def __neg__(self):
        return Poly([-x for x in self.c])

    def __sub__(self, o):
        return self + (-Poly.of(o))

    def __mul__(self, o):
        a, b = self.c, Poly.of(o).c
        if len(a) + len(b) > MAX_DEGREE + 2:
            raise TypeError("degree too high")
        out = [Fraction(0)] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                out[i + j] += x * y
        return Poly(out)

    def __truediv__(self, o):
        o = Poly.of(o)
        if len(o.c) != 1:
            raise TypeError("not a polynomial")
        return Poly([x / o.c[0] for x in self.c])

    def __pow__(self, n):
        if isinstance(n, Poly) and len(n.c) == 1:
            n = n.c[0]
        if not isinstance(n, (int, Fraction)) or Fraction(n).denominator != 1 or not 0 <= n <= MAX_DEGREE:
            raise TypeError("not a polynomial")
        out = Poly([1])
        for _ in range(int(n)):
            out = out * self
        return out

    __radd__ = __add__
    __rmul__ = __mul__

    def __rsub__(self, o):
        return Poly.of(o) - self

    def __rtruediv__(self, o):
        return Poly.of(o) / self

    def __call__(self, x):
        v = 0
        for k in reversed(self.c):
            v = v * x + k
        return v

    def diff(self):
        return Poly([i * x for i, x in enumerate(self.c)][1:] or [0])

    def divmod(self, o):
        r, d = list(self.c), o.c
        q = [Fraction(0)] * max(1, len(r) - len(d) + 1)
        while len(r) >= len(d) and any(r):
            k = r[-1] / d[-1]
            q[len(r) - len(d)] = k
            for i in range(1, len(d) + 1):
                r[-i] -= k * d[-i]
            r.pop()
        return Poly(q), Poly(r or [0])


def _gcd(a, b):
    while any(b.c):
        r = a.divmod(b)[1]
        a, b = b, Poly([x / r.c[-1] for x in r.c]) if any(r.c) else r
    return Poly([x / a.c[-1] for x in a.c])


def _poly_roots(p):
    """Every root of p, without repeats: Fractions when rational, floats when real, complex otherwise."""
    if len(p.c) < 2:
        return []
    p = p.divmod(_gcd(p, p.diff()))[0]      # repeated roots once each; they also ruin the iteration below
    out = []
    if len(p.c) > 3:
        n = len(p.c) - 1
        top = max(abs(x) for x in p.c)
        c = [float(x / top) for x in p.c]
        if c[-1] == 0.0:
            raise _calc().CalcError("the coefficients are too far apart in size to solve")
        size = 1 + max(abs(x / c[-1]) for x in c[:-1])
        z = [min(size, 1e6) ** 0.5 * complex(math.cos(a), math.sin(a)) for a in
             (2 * math.pi * k / n + 0.4 for k in range(n))]

        def f(x):
            v = 0j
            for k in reversed(c):
                v = v * x + k
            return v
        for _ in range(600):
            step = 0.0
            for i in range(n):
                d = complex(c[-1])
                for j in range(n):
                    if j != i:
                        d *= z[i] - z[j]
                if d == 0:
                    z[i] += 1e-6 + 1e-6j
                    step = 1.0
                    continue
                w = f(z[i]) / d
                z[i] -= w
                step = max(step, abs(w) / (1 + abs(z[i])))
            if step < 1e-15:
                break
        if step > 1e-9:
            raise _calc().CalcError("the roots did not converge")
        rest = p
        for r in z:                         # a rational root is taken out exactly, so the last ones come exact too
            if abs(r.imag) < 1e-7 * (1 + abs(r)):
                q = Fraction(r.real).limit_denominator(10000)
                if p(q) == 0 and q not in out:
                    out.append(q)
                    rest = rest.divmod(Poly([-q, 1]))[0]
        if len(rest.c) > 3:
            left = [r for r in z if not any(abs(r - float(q)) < 1e-6 * (1 + abs(r)) for q in out)]
            return _order(out + [r.real if abs(r.imag) < 1e-9 * (1 + abs(r)) else r for r in left])
        p = rest
    if len(p.c) == 2:
        out.append(-p.c[0] / p.c[1])
    elif len(p.c) == 3:
        c, b, a = p.c
        disc = b * b - 4 * a * c
        if disc >= 0:
            s = _calc()._root(disc, 2)
            if isinstance(s, Fraction):
                out += [(-b - s) / (2 * a), (-b + s) / (2 * a)]
            else:                           # the pair that does not subtract nearly equal numbers
                t = -(float(b) + math.copysign(s, b)) / 2
                out += [t / float(a), float(c) / t]
        else:
            s, re_ = _calc()._root(-disc, 2), -b / (2 * a)
            im = abs(s / (2 * a))
            out += [complex(re_, -im), complex(re_, im)]
    return _order(out)


def _order(roots):
    return sorted(roots, key=lambda r: (isinstance(r, complex), complex(r).real, complex(r).imag))


def _num(x):
    c = _calc()
    if isinstance(x, complex):
        def part(v):
            f = Fraction(v).limit_denominator(1000)
            return c.fmt(f if float(f) == v else v)
        re_, im = part(x.real), part(abs(x.imag))
        return (f"{re_} " if x.real else "") + (("- " if x.real else "-") if x.imag < 0 else "+ " if x.real else "") \
            + ("" if im == "1" else im) + "i"
    if isinstance(x, Fraction) and not c.is_exact(x):
        return f"{x.numerator}/{x.denominator} (≈ {c.fmt(x)})"
    return c.fmt(int(x) if isinstance(x, Fraction) and x.denominator == 1 else x)


def _names(node):
    """Names used as values in an expression (not the functions called)."""
    called = {id(n.func) for n in ast.walk(node) if isinstance(n, ast.Call)}
    return [n.id for n in ast.walk(node) if isinstance(n, ast.Name) and id(n) not in called]


def _unknowns(trees, env):
    c = _calc()
    seen = []
    for t in trees:
        for n in _names(t):
            if n not in env and not c.is_const(n) and n not in seen:
                seen.append(n)
    return seen


def _split(text, seps=",;"):
    """Split at top-level separators only: f(a, b), c is two parts."""
    out, depth, cur = [], 0, ""
    for ch in text:
        depth += (ch in "([") - (ch in ")]")
        if ch in seps and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return [x.strip() for x in out + [cur] if x.strip()]


def where(text, run):
    """'expr where a = 1, b = 2 kg' -> (expr, {name: value})."""
    m = re.search(r"\s(?:where|with|given|when)\s+(?=[A-Za-z_]\w*\s*=)", text, re.I)
    if not m:
        return text, {}
    env = {}
    for part in re.split(r"\s+and\s+|[,;]\s*(?=[A-Za-z_]\w*\s*=)", text[m.end():]):
        got = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*=\s*(.+?)\s*", part)
        if not got:
            raise _calc().CalcError(f"write values as name = number, not {part.strip()[:40]!r}")
        env[got.group(1)] = run.value(got.group(2), env)
    return text[:m.start()], env


# ---------------------------------------------------------------- conversions
_TEMP = {"c": "C", "degc": "C", "celsius": "C", "centigrade": "C", "f": "F", "degf": "F", "fahrenheit": "F", "k": "K",
         "kelvin": "K", "degk": "K"}
_TEMP_RE = re.compile(r"(-?\d+(?:\.\d+)?)\s*(?:°|degrees?\s+|deg\s+)?\s*([A-Za-z]+)\s+(?:to|in|into|as)\s+(?:°|degrees?\s+"
                      r"|deg\s+)?\s*([A-Za-z]+)", re.I)
_TO = re.compile(r"(.+?)\s+(?:to|in|into|as)\s+(?:an? |the )?([^\d\s+-][^+\-]*?)", re.I)
_HOW_MANY = re.compile(r"how many\s+([A-Za-z][\w ]*?)\s+(?:are\s+)?(?:there\s+)?(?:in|is|are|equal|make)\s+(?:an? )?(.+)", re.I)


def convert(text, env, run):
    """'100 km/h to m/s' -> '27.7777777778 m/s'; None when the text is not a conversion."""
    c = _calc()
    m = _TEMP_RE.fullmatch(text)
    if m and m.group(2).lower() in _TEMP and m.group(3).lower() in _TEMP:
        a, b, v = _TEMP[m.group(2).lower()], _TEMP[m.group(3).lower()], Fraction(m.group(1))
        k = v if a == "K" else v + Fraction("273.15") if a == "C" else (v - 32) * 5 / 9 + Fraction("273.15")
        if k < 0:
            raise c.CalcError("that is below absolute zero")
        r = k if b == "K" else k - Fraction("273.15") if b == "C" else (k - Fraction("273.15")) * 9 / 5 + 32
        return r, "K" if b == "K" else "°" + b
    m = _HOW_MANY.fullmatch(text)
    if m:
        want = m.group(1)
        text = m.group(2) if re.match(r"[\d.(]", m.group(2)) else "1 " + m.group(2)
    else:
        m = _TO.fullmatch(text)
        if not m:
            return None
        text, want = m.group(1), m.group(2)
    want = want.strip()
    words = re.findall(r"[^\W\d]+", want)
    if not words or not all(U.unit("inch" if w == "in" else w) for w in words):
        raise c.CalcError(f"{want[:40]!r} is not a unit I know")
    unit = run.value("1 " + want, {})
    v, uv, _ = U.same(run.value(text, env), unit, "converted into each other")
    return c._op(ast.Div, v, uv), want


# ---------------------------------------------------------------- equations
def solve(text, env, run):
    c = _calc()
    m = re.search(r"\s+for\s+([A-Za-z_]\w*(?:\s*(?:,|and)\s*[A-Za-z_]\w*)*)\s*$", text)
    asked = re.split(r"\s*(?:,|\band\b)\s*", m.group(1)) if m else []
    text = text[:m.start()] if m else text
    eqs = [e for part in _split(text) for e in re.split(r"\s+and\s+", part)]
    if len(eqs) > 8:
        raise c.CalcError("at most 8 equations")
    pairs = []
    for e in eqs:
        sides = e.split("=")
        if len(sides) > 2 or not all(s.strip() for s in sides):
            raise c.CalcError("write an equation as left = right")
        pairs.append([run.parse(s, env, variables=True) for s in (sides if len(sides) == 2 else sides + ["0"])])
    unknown = _unknowns([t for p in pairs for t, _ in p], env)
    if not asked:
        asked = unknown
    if not asked:
        raise c.CalcError("there is no unknown to solve for")
    if any(isinstance(v, U.Q) for v in env.values()):       # G beside values in kg and m is the constant
        unknown = [n for n in unknown if n in asked or n not in U.CONSTANTS]
    left, note = sorted(set(unknown) - set(asked)), ""
    if left and (len(eqs) > 1 or len(asked) > 1 or not set(asked) <= set(unknown)):
        raise c.CalcError("no value for " + ", ".join(left)
                          + ": give it one with 'where', or name the unknown with 'for x'")
    if left and env:
        note = f" (no value was given for {', '.join(left)})"
    if any(isinstance(v, U.Q) for v in env.values()) and not left:
        if len(eqs) > 1 or len(asked) > 1 or "=" not in eqs[0]:
            raise c.CalcError("a system is solved in plain numbers: put every value in SI units first")
        return _with_units(eqs[0], asked[0], env)

    def side(i, vals):
        l, r = pairs[i]
        return c._op(ast.Sub, run.walk(*l, dict(env, **vals)), run.walk(*r, dict(env, **vals)))
    if set(unknown) - set(asked):       # solved in letters: v = sqrt(2*K/m)
        return rearrange(eqs[0], asked[0]) + note
    if len(pairs) == 1 and len(asked) == 1:
        return _solve_one(lambda x: side(0, {asked[0]: x}), asked[0])
    if len(pairs) < len(asked):
        raise c.CalcError(f"{len(pairs)} equation(s) cannot fix {len(asked)} unknowns ({', '.join(asked)})")
    return _solve_linear(side, len(pairs), asked)


def _both(eq):
    left, _, right = eq.partition("=")
    if not left.strip() or not right.strip() or "=" in right:
        raise _calc().CalcError("write an equation as left = right")
    return X.read(left), X.read(right)


def rearrange(eq, x):
    many, note = X.isolate(*_both(eq), x)
    return " or ".join(f"{x} = {X.show(m)}" for m in many) + (f" ({note})" if note else "")


def _with_units(eq, x, env):
    """One equation whose values have units: rearranged first, then worked out."""
    c = _calc()
    many, note = X.isolate(*_both(eq), x)
    out = []
    for m in many:
        try:
            v = X.value(m, env)
        except (ArithmeticError, ValueError):
            if len(many) == 1:
                raise
            continue
        v = int(v) if isinstance(v, Fraction) and v.denominator == 1 else v
        said = f"{x} {'=' if c.is_exact(v) else '≈'} {c.fmt(v)}"
        if said not in out:
            out.append(said)
    if not out:
        raise c.CalcError(f"those values give no real {x}")
    return " or ".join(out) + f" (from {x} = {X.show(many[0])}" + (f"; {note})" if note else ")")


def _solve_linear(side, n, names):
    c = _calc()
    rows = []
    zero = {x: Fraction(0) for x in names}
    for i in range(n):
        b = side(i, zero)
        k = [c._op(ast.Sub, side(i, dict(zero, **{x: Fraction(1)})), b) for x in names]
        # linear means the value at any other point follows from those: checked, not assumed
        for t in (Fraction(3), Fraction(-7, 2)):
            pt = {x: t + j * j for j, x in enumerate(names)}
            want = b + sum(a * pt[x] for a, x in zip(k, names))
            got = side(i, pt)
            if isinstance(got, U.Q) or abs(got - want) > 1e-9 * (1 + abs(want)):
                raise c.CalcError("only a linear system can be solved (one equation may be nonlinear)")
        rows.append([Fraction(a) for a in k] + [-Fraction(b)])
    done = 0
    for col in range(len(names)):
        piv = next((r for r in range(done, n) if rows[r][col] != 0), None)
        if piv is None:
            continue
        rows[done], rows[piv] = rows[piv], rows[done]
        rows[done] = [x / rows[done][col] for x in rows[done]]
        for r in range(n):
            if r != done and rows[r][col] != 0:
                rows[r] = [x - rows[r][col] * y for x, y in zip(rows[r], rows[done])]
        done += 1
    if any(not any(r[:-1]) and r[-1] != 0 for r in rows):
        return "no solution (the equations contradict each other)"
    if done < len(names):
        return "infinitely many solutions (the equations do not fix every unknown)"
    return ", ".join(f"{x} = {_num(rows[i][-1])}" for i, x in enumerate(names))


def _solve_one(f, x):
    c = _calc()
    try:
        p = f(Poly([0, 1]))
        p = p if isinstance(p, Poly) else Poly.of(p)
    except (TypeError, ZeroDivisionError, c.CalcError):
        p = None
    if p is not None:
        if len(p.c) == 1:
            return f"true for every {x}" if p.c[0] == 0 else "no solution"
        return " or ".join(f"{x} = {_num(r)}" for r in _poly_roots(p))
    c.tick()

    def g(v):
        try:
            y = f(float(v))
            return float(y) if not isinstance(y, U.Q) else math.nan
        except (ArithmeticError, ValueError):
            c.tick()
            return math.nan
    # finer near zero, where most answers are; every sign change is closed in on and then checked to be a root
    grid = [k / 50 for k in range(-1000, 1001)] + [s * (20 + k * 0.5) for s in (-1, 1) for k in range(1, 1961)]
    # tiny and huge positive values too (a radius, a mass, a rate)
    grid = sorted(set(grid + [10 ** (k / 8) for k in range(-240, 241)]))
    ys = [g(v) for v in grid]
    found = [v for v, y in zip(grid, ys) if y == 0]
    for a, b, ya, yb in zip(grid, grid[1:], ys, ys[1:]):
        if not (ya * yb < 0):
            continue
        for _ in range(200):
            mid = (a + b) / 2
            ym = g(mid)
            if mid in (a, b) or ym == 0 or ym != ym:
                break
            a, b, ya = (mid, b, ym) if ya * ym > 0 else (a, mid, ya)
        y0 = abs(g(mid))
        if y0 <= 1e-6 * max(1.0, abs(ya), abs(yb)) and y0 == y0 and abs(yb) < 1e6 * (1 + y0):
            found.append(mid)
    roots = []
    for r in sorted(found, key=abs):
        if not any(abs(r - q) <= 1e-9 * max(abs(r), abs(q)) for q in roots):
            roots.append(r)
    note = f"numeric search from {-SEARCH} to {SEARCH}, and positive values up to 1e30"
    if not roots:
        return f"no real solution found ({note}; one where the curve only touches zero can be missed)"
    more = f"; the {8} nearest zero of {len(roots)} found" if len(roots) > 8 else ""
    return " or ".join(f"{x} ≈ {c.fmt(r)}" for r in sorted(roots[:8])) + f" ({note}{more})"


# ---------------------------------------------------------------- calculus
def integrate(f, a, b):
    """Tanh-sinh quadrature of f over [a, b], either end may be infinite. Refused unless two passes agree."""
    c = _calc()
    if a == b:
        return 0.0
    if a > b:
        return -integrate(f, b, a)
    if math.isinf(a) and math.isinf(b):
        return integrate(f, a, 0.0) + integrate(f, 0.0, b)
    if math.isinf(b):
        return integrate(lambda t: f(a + t / (1 - t)) / (1 - t) ** 2 if t < 1 else 0.0, 0.0, 1.0)
    if math.isinf(a):
        return integrate(lambda t: f(-t), -b, math.inf)
    mid, half = (a + b) / 2, (b - a) / 2

    def at(t):
        u = math.pi / 2 * math.sinh(t)
        w = math.pi / 2 * math.cosh(t) / math.cosh(u) ** 2
        # the distance to the near end, kept exact where 1 - tanh(u) would round to 0
        gap = half * 2 / (1 + math.exp(2 * abs(u)))
        x = b - gap if u > 0 else a + gap if u < 0 else mid
        if x <= a or x >= b or w == 0:
            return 0.0
        return w * f(x)
    h, total = 0.5, sum(at(k * 0.5) for k in range(-8, 9))
    last, err = total * h, math.inf
    for _ in range(9):
        h /= 2
        total += sum(at(k * h) for k in range(-int(4 / h) + 1, int(4 / h), 2))
        now = total * h
        prev, err, last = err, abs(now - last), now
        if err <= 1e-12 * (abs(now) + 1e-3) or (err <= 1e-9 * abs(now) and prev <= 1e-7 * abs(now)):
            return now * half
    raise c.CalcError("the integral did not settle: it may diverge, or the function may jump or blow up inside the range")


def derivative(f, x, order=1):
    """Central differences refined by Richardson's extrapolation; refused when the refinements do not agree."""
    c = _calc()
    if order == 2:
        def est(h):
            return (f(x + h) - 2 * f(x) + f(x - h)) / (h * h)
    else:
        def est(h):
            return (f(x + h) - f(x - h)) / (2 * h)
    h, row, best, err = 0.1 * max(1.0, abs(x)) if abs(x) < 1e3 else abs(x) * 1e-2, [], None, math.inf
    for i in range(12):
        try:
            new = [est(h / 1.6 ** i)]
        except (ArithmeticError, ValueError):
            row = []        # the wide steps can leave the domain (ln near 0)
            continue
        for j, old in enumerate(row, 1):
            k = 1.6 ** (2 * j)
            new.append((k * new[j - 1] - old) / (k - 1))
        if row:
            e = abs(new[-1] - row[-1])
            if e < err:
                best, err = new[-1], e
        row = new
    one = [(f(x + 1e-6 * max(1, abs(x))) - f(x)), (f(x) - f(x - 1e-6 * max(1, abs(x))))]
    if best is None or err > 1e-4 * (1 + abs(best)) or (
            order == 1 and abs(one[0] - one[1]) > 1e-3 * (abs(one[0]) + abs(one[1])) + 1e-9 * (1 + abs(f(x)))):
        raise c.CalcError("no clear derivative there (a corner, a jump, or the edge of the domain)")
    return best


_FROM_TO = re.compile(r"(?:the\s+)?(?:definite\s+)?(?:integral|integrate)\s+(?:of\s+)?(.+?)(?:\s+d([a-z]))?\s+from\s+"
                      r"(?:[a-z]\s*=\s*)?(.+?)\s+to\s+(.+?)(?:\s+d([a-z]))?", re.I)
_DERIV = re.compile(r"(?:the\s+)?(second\s+)?(?:derivative|differentiate|slope)\s+(?:of\s+)?(.+?)\s+at\s+"
                    r"(?:([a-z])\s*=\s*)?(.+?)", re.I)


def _one_var(tree, env, named):
    c = _calc()
    free = _unknowns([tree], env)
    if named and named not in free and not free:
        return named
    if named in free and len(free) == 1:
        return named
    if len(free) != 1:
        raise c.CalcError("give every letter but one a value" if free else "there is no variable in that")
    return free[0]


def _float(v, what):
    if isinstance(v, (U.Q, list, Poly)):
        raise _calc().CalcError(f"{what} takes plain numbers: put every value in SI units first")
    return float(v)


def _tidy(v):
    """A numeric result that is a simple fraction to 12 digits is shown as one (9.00000000000001 -> 9)."""
    f = Fraction(v).limit_denominator(1000)
    return float(f) if abs(float(f) - v) <= 1e-11 * (1 + abs(v)) else v


def _limit(text, env, run):
    m = re.fullmatch(r"\s*([-+]?)\s*(?:inf(?:inity)?|∞|oo)\s*", text, re.I)
    return (-math.inf if m.group(1) == "-" else math.inf) if m else _float(run.value(text, env), "an integral")


def calculus(text, env, run):
    c = _calc()
    m = _FROM_TO.fullmatch(text)
    if m:
        tree, src = run.parse(m.group(1), env, variables=True)
        x = _one_var(tree, env, m.group(2) or m.group(5) or "x")
        a, b = _limit(m.group(3), env, run), _limit(m.group(4), env, run)
        return _tidy(integrate(lambda v: _float(run.walk(tree, src, dict(env, **{x: v})), "an integral"), a, b))
    m = _DERIV.fullmatch(text)
    if m:
        tree, src = run.parse(m.group(2), env, variables=True)
        x = _one_var(tree, env, m.group(3) or "x")
        at = _float(run.value(m.group(4), env), "a derivative")
        return _tidy(derivative(lambda v: _float(run.walk(tree, src, dict(env, **{x: v})), "a derivative"), at,
                                2 if m.group(1) else 1))
    if re.match(r"(?:the\s+)?(?:(?:in)?definite\s+)?(?:integral|integrate|(?:second\s+)?derivative|differentiate)\b", text, re.I):
        return _formula(text)
    return None


_WRT = re.compile(r"(.+?)\s+(?:with respect to|w\.?r\.?t\.?|by|for|in)\s+([A-Za-z_]\w*)", re.I)


def _formula(text):
    """A derivative or an indefinite integral, as a formula."""
    c = _calc()
    m = re.match(r"(?:the\s+)?(?:indefinite\s+)?(second\s+)?(\w+)\s+(?:of\s+)?(.+)", text, re.I)
    if not m or re.search(r"\s(?:from|at)(?:\s|$)", text, re.I):
        raise c.CalcError("write 'integral of f', 'integral of f from a to b', 'derivative of f' or 'derivative of f at "
                          "x = a'")
    word, body, x = m.group(2).lower(), m.group(3), None
    got = _WRT.fullmatch(body)
    if got:
        body, x = got.group(1), got.group(2)
    integral = word.startswith("integra")
    if integral and not x:
        got = re.fullmatch(r"(.+?)\s*\bd([a-z])", body)
        if got:
            body, x = got.group(1), got.group(2)
    f = X.read(re.sub(r"^(?:f\(x\)|y)\s*=\s*", "", body.strip()))
    free = X.names(f)
    x = x or ("x" if re.search(r"(?<![A-Za-z_])x(?!\w)", body) or not free else next(iter(free)) if len(free) == 1 else "t" if "t" in free else None)
    if x is None:
        raise c.CalcError(f"with respect to which letter? Add 'with respect to {sorted(free)[0]}'")
    if integral:
        return X.show(X.antiderivative(f, x)) + " + C"
    return X.show(X.derivative(f, x, 2 if m.group(1) else 1))


# ---------------------------------------------------------------- lists: statistics, vectors, matrices
def _flat(a):
    a = a[0] if len(a) == 1 and isinstance(a[0], list) else list(a)
    if not a or any(isinstance(x, list) for x in a):
        raise _calc().CalcError("give a list of numbers")
    return a


def _stat(fn, squared=False):
    """A statistic of numbers that may carry a unit."""
    def go(*a):
        a = _flat(a)
        d = U.split(a[0])[1]
        vals = [U.same(x, a[0])[0] for x in a]
        return U.make(fn(vals), [x * (2 if squared else 1) for x in d])
    return go


def _var(a, less):
    if len(a) - less < 1:
        raise _calc().CalcError("needs at least two values")
    m = Fraction(sum(a)) / len(a) if all(isinstance(x, (int, Fraction)) for x in a) else sum(a) / len(a)
    return sum((x - m) ** 2 for x in a) / (len(a) - less)


def _median(a):
    a, n = sorted(a), len(a)
    return a[n // 2] if n % 2 else (a[n // 2 - 1] + a[n // 2]) / (2 if isinstance(a[n // 2], float) else Fraction(2))


def _mean(a):
    return sum(a) / (len(a) if any(isinstance(x, float) for x in a) else Fraction(len(a)))


def _matrix(m, square=False):
    if not isinstance(m, list) or not m or not all(isinstance(r, list) and len(r) == len(m[0]) and r for r in m) \
            or any(isinstance(x, (list, U.Q)) for r in m for x in r) or len(m) > 12 or len(m[0]) > 12:
        raise _calc().CalcError("a matrix is written [[1, 2], [3, 4]], plain numbers, up to 12 by 12")
    if square and len(m) != len(m[0]):
        raise _calc().CalcError("the matrix must be square")
    return [[Fraction(x) for x in r] for r in m]


def _reduce(m):
    """(determinant, inverse or None) by exact elimination."""
    n = len(m)
    a = [r + [Fraction(int(i == j)) for j in range(n)] for i, r in enumerate(m)]
    det = Fraction(1)
    for col in range(n):
        piv = next((r for r in range(col, n) if a[r][col] != 0), None)
        if piv is None:
            return Fraction(0), None
        if piv != col:
            a[col], a[piv], det = a[piv], a[col], -det
        det *= a[col][col]
        a[col] = [x / a[col][col] for x in a[col]]
        for r in range(n):
            if r != col and a[r][col] != 0:
                a[r] = [x - a[r][col] * y for x, y in zip(a[r], a[col])]
    return det, [r[n:] for r in a]


def _inv(m):
    got = _reduce(_matrix(m, True))[1]
    if got is None:
        raise _calc().CalcError("the matrix has no inverse (its determinant is 0)")
    return got


def _vec(*vs):
    if not all(isinstance(v, list) and v and not any(isinstance(x, list) for x in v) for v in vs) \
            or len({len(v) for v in vs}) != 1:
        raise _calc().CalcError("give vectors of the same length, like [1, 2, 3]")
    return vs


def _dot(a, b):
    c = _calc()
    _vec(a, b)
    out = c._op(ast.Mult, a[0], b[0])
    for x, y in zip(a[1:], b[1:]):
        out = c._op(ast.Add, out, c._op(ast.Mult, x, y))
    return out


def _cross(a, b):
    c = _calc()
    _vec(a, b)
    if len(a) != 3:
        raise c.CalcError("a cross product needs two vectors of 3")

    def t(i, j):
        return c._op(ast.Sub, c._op(ast.Mult, a[i], b[j]), c._op(ast.Mult, a[j], b[i]))
    return [t(1, 2), t(2, 0), t(0, 1)]


def _matmul(a, b):
    a, b = _matrix(a), _matrix(b)
    if len(a[0]) != len(b):
        raise _calc().CalcError("the first matrix needs as many columns as the second has rows")
    return [[sum(x * y for x, y in zip(r, col)) for col in zip(*b)] for r in a]


FUNCS = {
    "mean": _stat(_mean), "average": _stat(_mean), "avg": _stat(_mean), "median": _stat(_median),
    "stdev": _stat(lambda a: _calc()._root(_var(a, 1), 2)), "pstdev": _stat(lambda a: _calc()._root(_var(a, 0), 2)),
    "variance": _stat(lambda a: _var(a, 1), True), "pvariance": _stat(lambda a: _var(a, 0), True),
    "det": lambda m: _reduce(_matrix(m, True))[0], "inv": _inv, "matmul": _matmul, "dot": _dot, "cross": _cross,
    "transpose": lambda m: [list(r) for r in zip(*_matrix(m))],
    "norm": lambda v: _calc()._fn_root(_dot(v, v), 2),
    "normcdf": lambda z, mu=0, sd=1: 0.5 * math.erfc(-(float(z) - float(mu)) / (float(sd) * math.sqrt(2))),
}
