"""gnoc_symbols.py - formulas as formulas, for gnoc_calc: derivatives, antiderivatives and rearranging, in letters.

    derivative of x^3 + 2x     3*x^2 + 2
    integral of x*sin(x)       sin(x) - x*cos(x) + C
    rearrange KE = 1/2*m*v^2 for v     v = sqrt(2*KE/m)

An expression is a tuple: a number is a Fraction, a name ("v", name), a sum ("+", terms), a product ("*", factors),
a power ("^", base, exponent) and a function ("f", name, argument). Every result is put back and tried at several
points before it is given; one that does not check is refused, never guessed. Standard library only.
"""
import ast
import math
from fractions import Fraction as Fr

MAX_NODES = 1500
HALF = Fr(1, 2)
E = ("v", "e")
PI = ("v", "pi")


def _calc():
    import gnoc_calc
    return gnoc_calc


def _no(why):
    return _calc().CalcError(why)


def isnum(x):
    return isinstance(x, Fr)


def V(name):
    return ("v", name)


# ---------------------------------------------------------------- building, with the simplest form kept
def add(*terms):
    seen, const = {}, Fr(0)
    todo = list(terms)
    while todo:
        t = todo.pop(0)
        if isnum(t):
            const += t
        elif t[0] == "+":
            todo[:0] = t[1]
        else:
            k, rest = _coef(t)
            seen[rest] = seen.get(rest, Fr(0)) + k
    out = [mul(k, rest) for rest, k in seen.items() if k]
    if const or not out:
        out.append(const)
    return out[0] if len(out) == 1 else ("+", tuple(out))


def _coef(t):
    """(number, the rest) of a product."""
    if t[0] == "*" and isnum(t[1][0]):
        rest = t[1][1:]
        return t[1][0], rest[0] if len(rest) == 1 else ("*", rest)
    return Fr(1), t


def mul(*factors):
    k, powers, todo = Fr(1), {}, list(factors)
    while todo:
        f = todo.pop(0)
        if isnum(f):
            k *= f
        elif f[0] == "*":
            todo[:0] = f[1]
        else:
            b, p = (f[1], f[2]) if f[0] == "^" else (f, Fr(1))
            powers[b] = add(powers[b], p) if b in powers else p
    if not k:
        return Fr(0)
    out = []
    for b, p in powers.items():
        q = pow_(b, p)
        if isnum(q):
            k *= q
        elif q[0] == "*":
            items = list(powers.items())        # a power that came apart: its factors join the others
            left = items[[x for x, _ in items].index(b) + 1:]
            return mul(k, *out, *q[1], *[pow_(x, y) for x, y in left])
        else:
            out.append(q)
    if not k:
        return Fr(0)
    if not out:
        return k
    if k != 1:
        if len(out) == 1 and out[0][0] == "+":      # 2*(a + b) is written out
            return add(*[mul(k, t) for t in out[0][1]])
        out.insert(0, k)
    return out[0] if len(out) == 1 else ("*", tuple(out))


def pow_(b, p):
    if isnum(p):
        if p == 0:
            return Fr(1)
        if p == 1:
            return b
        if isnum(b):
            if b == 0:
                if p < 0:
                    raise _no("division by zero")
                return Fr(0)
            if b == 1:
                return b
            if p.denominator == 1 and abs(p) <= 200:
                return b ** int(p)
            if p.denominator in (2, 3) and b > 0 and abs(p.numerator) < 50:
                r = _calc()._root(b, p.denominator)
                if isinstance(r, Fr):
                    return r ** p.numerator
        elif b[0] == "^" and isnum(b[2]) and (p.denominator == 1 or b[2].numerator % 2):
            return pow_(b[1], b[2] * p)
        elif b[0] == "*" and p.denominator == 1:
            return mul(*[pow_(f, p) for f in b[1]])
        elif b[0] == "*" and p < 0 and any(not isnum(f) and f[0] == "^" and isnum(f[2]) and f[2] < 0 for f in b[1]):
            return pow_(pow_(b, Fr(-1)), -p)        # 1/sqrt(F/m) is sqrt(m/F)
    elif isnum(b) and b == 1:
        return b
    if b == E and not isnum(p) and p[0] == "f" and p[1] == "ln":
        return p[2]
    return ("^", b, p)


def fn(name, a):
    if name == "sqrt":
        return pow_(a, HALF)
    if name == "cbrt":
        return pow_(a, Fr(1, 3))
    if name == "exp":
        return pow_(E, a)
    if isnum(a) and a == 0 and name in ("sin", "tan", "asin", "atan", "sinh", "tanh"):
        return Fr(0)
    if isnum(a) and a == 0 and name in ("cos", "cosh") or a == E and name == "ln":
        return Fr(1)
    if isnum(a) and a == 1 and name in ("ln", "log2", "log10"):
        return Fr(0)
    if name == "ln" and not isnum(a) and a[0] == "^" and a[1] == E:
        return a[2]
    return ("f", name, a)


def neg(a):
    return mul(Fr(-1), a)


def div(a, b):
    return mul(a, pow_(b, Fr(-1)))


FNS = {"sqrt", "cbrt", "exp", "ln", "log2", "log10", "sin", "cos", "tan", "asin", "acos", "atan", "sinh", "cosh",
       "tanh", "abs"}


def read(text):
    """The expression in some typed maths; every name in it is a letter, never a unit."""
    tree, _ = _calc()._parse(text, {}, variables=True)
    return _from(tree)


def _from(n, depth=0):
    if depth > 60:
        raise _no("too deeply nested")
    if isinstance(n, ast.Constant):
        return Fr(n.value)
    if isinstance(n, ast.Name):
        return PI if n.id.lower() == "pi" else V(n.id)
    if isinstance(n, ast.UnaryOp):
        a = _from(n.operand, depth + 1)
        return neg(a) if isinstance(n.op, ast.USub) else a
    if isinstance(n, ast.BinOp):
        a, b = _from(n.left, depth + 1), _from(n.right, depth + 1)
        if isinstance(n.op, ast.Pow) and isnum(a) and isnum(b) and abs(b) > 200:
            raise _no("the result is too large")
        op = {ast.Add: add, ast.Mult: mul, ast.Div: div, ast.Pow: pow_, ast.Sub: lambda x, y: add(x, neg(y))}
        if type(n.op) in op:
            return op[type(n.op)](a, b)
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
        name, args = n.func.id.lower(), [_from(a, depth + 1) for a in n.args]
        if name == "log" and len(args) in (1, 2):
            return fn("log10", args[0]) if len(args) == 1 else div(fn("ln", args[0]), fn("ln", args[1]))
        if name in FNS and len(args) == 1:
            return fn(name, args[0])
        raise _no(f"{name} cannot be worked with as a formula")
    raise _no("that cannot be worked with as a formula")


# ---------------------------------------------------------------- writing it back
def show(x):
    return _show(x)[0]


def _show(x):
    """(text, how tightly it holds: 1 a sum, 2 a product, 3 a power, 4 an atom)"""
    if isnum(x):
        if x.denominator == 1:
            return str(x.numerator), 4 if x >= 0 else 1
        d = _calc().fmt(x)
        # 9.81 as typed, but a third as 1/3
        return (d, 4 if x > 0 else 1) if len(d) <= 8 and x.denominator > 16 and _calc().is_exact(x) else (
            f"{x.numerator}/{x.denominator}", 2 if x > 0 else 1)
    if x[0] == "v":
        return x[1], 4
    if x[0] == "f":
        return f"{x[1]}({show(x[2])})", 4
    if x[0] == "+":
        out, parts = "", [(show(t), isnum(t)) for t in x[1]]
        if len(parts) == 2 or parts[0][0].startswith("-"):      # 1 - x^2, not -x^2 + 1
            parts.sort(key=lambda p: (p[0].startswith("-"), p[1]))
        for s, _ in parts:
            out += s if not out else f" - {s[1:]}" if s.startswith("-") else f" + {s}"
        return out, 1
    if x[0] == "^":
        if x[2] == HALF:
            return f"sqrt({show(x[1])})", 4
        if x[2] == Fr(1, 3):
            return f"cbrt({show(x[1])})", 4
        if isnum(x[2]) and x[2] < 0:
            return _show(("*", (x,)))
        b, bp = _show(x[1])
        p, pp = _show(x[2])
        return f"{b if bp > 3 else f'({b})'}^{p if pp > 3 else f'({p})'}", 3
    k, rest = Fr(1), []
    top, under = [], []
    for f in x[1]:
        if isnum(f):
            k = f
        else:
            rest.append(f)
    for f in rest:
        if f[0] == "^" and isnum(f[2]) and f[2] < 0:
            under.append(pow_(f[1], -f[2]))
        else:
            top.append(f)
    sign, k = ("-", -k) if k < 0 else ("", k)
    decimal = k.denominator > 16 and _calc().is_exact(k) and len(_calc().fmt(k)) <= 8
    if decimal:
        top.insert(0, k)
    else:
        if k.numerator != 1:
            top.insert(0, Fr(k.numerator))
        if k.denominator != 1:
            under.insert(0, Fr(k.denominator))

    def join(fs):
        return "*".join(s if p > 2 or len(fs) == 1 else f"({s})" for s, p in map(_show, fs))
    s = join(top) if top else "1"
    if under:
        if len(top) == 1 and _show(top[0])[1] < 2:
            s = f"({s})"
        u = join(under)
        s += f"/{u}" if len(under) == 1 and _show(under[0])[1] > 2 else f"/({u})"
    elif sign and len(top) == 1 and _show(top[0])[1] < 2:
        s = f"({s})"
    return sign + s, 1 if sign else 2


def names(x):
    if isnum(x):
        return set()
    if x[0] == "v":
        return set() if x in (E, PI) else {x[1]}
    return set().union(*[names(y) for y in (x[1] if x[0] in "+*" else x[1:] if x[0] == "^" else x[2:])])


def size(x):
    if isnum(x) or x[0] == "v":
        return 1
    return 1 + sum(size(y) for y in (x[1] if x[0] in "+*" else x[1:] if x[0] == "^" else x[2:]))


def _limit(x):
    _calc().tick()
    if size(x) > MAX_NODES:
        raise _no("the formula gets too long")
    return x


_TREES = {}


def value(x, env):
    """The number (or quantity) a formula gives for the values in env, worked out by the calculator itself."""
    c = _calc()
    key = (x, frozenset(env))       # a numeric search asks for the same formula thousands of times
    tree = _TREES.get(key)
    if tree is None:
        if len(_TREES) > 200:
            _TREES.clear()
        tree = _TREES[key] = c._parse(show(x), env)[0]
    return c._walk(tree, env)


def subst(x, name, by):
    if isnum(x):
        return x
    if x[0] == "v":
        return by if x[1] == name else x
    if x[0] in "+*":
        return (add if x[0] == "+" else mul)(*[subst(y, name, by) for y in x[1]])
    if x[0] == "^":
        return pow_(subst(x[1], name, by), subst(x[2], name, by))
    return fn(x[1], subst(x[2], name, by))


def expand(x):
    """Products of sums multiplied out."""
    _limit(x)
    if isnum(x) or x[0] == "v":
        return x
    if x[0] == "+":
        return add(*[expand(t) for t in x[1]])
    if x[0] == "f":
        return fn(x[1], expand(x[2]))
    if x[0] == "^":
        b = expand(x[1])
        if not isnum(b) and b[0] == "+" and isnum(x[2]) and x[2].denominator == 1 and 2 <= x[2] <= 12:
            out = b
            for _ in range(int(x[2]) - 1):
                out = _times(out, b)
            return out
        return pow_(b, expand(x[2]))
    out = Fr(1)
    for f in x[1]:
        out = _times(out, expand(f))
    return out


def _times(a, b):
    ta = a[1] if not isnum(a) and a[0] == "+" else (a,)
    tb = b[1] if not isnum(b) and b[0] == "+" else (b,)
    return _limit(add(*[mul(p, q) for p in ta for q in tb]))


# ---------------------------------------------------------------- derivatives
def _d_fn(name, u):
    one = Fr(1)
    if name == "abs":
        return div(u, fn("abs", u))
    return {
        "ln": lambda: pow_(u, Fr(-1)), "log10": lambda: div(one, mul(u, fn("ln", Fr(10)))),
        "log2": lambda: div(one, mul(u, fn("ln", Fr(2)))), "sin": lambda: fn("cos", u),
        "cos": lambda: neg(fn("sin", u)), "tan": lambda: pow_(fn("cos", u), Fr(-2)),
        "asin": lambda: pow_(add(one, neg(pow_(u, Fr(2)))), -HALF),
        "acos": lambda: neg(pow_(add(one, neg(pow_(u, Fr(2)))), -HALF)),
        "atan": lambda: pow_(add(one, pow_(u, Fr(2))), Fr(-1)), "sinh": lambda: fn("cosh", u),
        "cosh": lambda: fn("sinh", u), "tanh": lambda: pow_(fn("cosh", u), Fr(-2))}[name]()


def diff(x, v):
    _limit(x)
    if v not in names(x):
        return Fr(0)
    if x[0] == "v":
        return Fr(1)
    if x[0] == "+":
        return add(*[diff(t, v) for t in x[1]])
    if x[0] == "*":
        return add(*[mul(*x[1][:i], diff(f, v), *x[1][i + 1:]) for i, f in enumerate(x[1])])
    if x[0] == "f":
        return mul(_d_fn(x[1], x[2]), diff(x[2], v))
    b, p = x[1], x[2]
    if v not in names(p):
        return mul(p, pow_(b, add(p, Fr(-1))), diff(b, v))
    if v not in names(b):
        return mul(x, fn("ln", b), diff(p, v))
    return mul(x, add(mul(diff(p, v), fn("ln", b)), div(mul(p, diff(b, v)), b)))


# ---------------------------------------------------------------- antiderivatives
def _linear(x, v):
    """a when x is a*v + b, else None."""
    a = diff(x, v)
    return a if v not in names(a) and a != 0 else None


def _anti_core(x, v):
    """The antiderivative of one factor whose argument is linear in v, else None."""
    if x == V(v):
        return mul(HALF, pow_(x, Fr(2)))
    if x[0] == "^":
        a = _linear(x[1], v)
        if a is not None and v not in names(x[2]):
            if x[2] == -1:
                return div(fn("ln", fn("abs", x[1])), a)
            n = add(x[2], Fr(1))
            return div(pow_(x[1], n), mul(n, a))
        a = _linear(x[2], v) if v in names(x[2]) and v not in names(x[1]) else None
        if a is not None:
            return div(x, mul(a, fn("ln", x[1])))
        if x[2] == 2 and x[1][0] == "f" and x[1][1] in ("sin", "cos") and _linear(x[1][2], v) is not None:
            u = x[1][2]
            half = div(fn("sin", mul(Fr(2), u)), mul(Fr(4), _linear(u, v)))
            return add(mul(HALF, V(v)), neg(half) if x[1][1] == "sin" else half)
        if x[2] == -2 and x[1][0] == "f" and x[1][1] == "cos" and _linear(x[1][2], v) is not None:
            return div(fn("tan", x[1][2]), _linear(x[1][2], v))
        if x[2] == -1 and x[1][0] == "+":           # 1/(k + c*v^2) with both positive
            c2 = mul(HALF, diff(diff(x[1], v), v))
            k = subst(x[1], v, Fr(0))
            if v not in names(c2) and c2 != 0 and add(x[1], neg(k), neg(mul(c2, pow_(V(v), Fr(2))))) == 0 \
                    and not (isnum(k) and k < 0) and not (isnum(c2) and c2 < 0):
                r = pow_(mul(k, c2), HALF)
                return div(fn("atan", div(mul(c2, V(v)), r)), r)
    if x[0] == "f":
        a, u = _linear(x[2], v), x[2]
        if a is None:
            return None
        got = {"sin": lambda: neg(fn("cos", u)), "cos": lambda: fn("sin", u), "sinh": lambda: fn("cosh", u),
               "cosh": lambda: fn("sinh", u), "ln": lambda: add(mul(u, fn("ln", u)), neg(u)),
               "tan": lambda: neg(fn("ln", fn("abs", fn("cos", u)))), "tanh": lambda: fn("ln", fn("cosh", u))}
        return div(got[x[1]](), a) if x[1] in got else None
    return None


def anti(x, v, depth=0):
    """An antiderivative of x, or None when it is not one of the kinds known here."""
    _limit(x)
    if depth > 30:
        return None
    if v not in names(x):
        return mul(x, V(v))
    if x[0] == "+":
        parts = [anti(t, v, depth + 1) for t in x[1]]
        return None if None in parts else add(*parts)
    fs = x[1] if x[0] == "*" else (x,)
    const = [f for f in fs if v not in names(f)]
    var = [f for f in fs if v in names(f)]
    if const:
        got = anti(mul(*var), v, depth + 1)
        return None if got is None else mul(*const, got)
    if len(var) == 1:
        got = _anti_core(var[0], v)
        if got is not None:
            return got
    for i, f in enumerate(var):         # f(u)*u': the argument's own derivative stands beside it
        inner = f[2] if f[0] == "f" else f[1] if f[0] == "^" and v not in names(f[2]) else f[2] if f[0] == "^" else f
        rest = mul(*var[:i], *var[i + 1:])
        for u in {inner, f}:
            if u == V(v):
                continue
            k = div(rest, diff(u, v)) if diff(u, v) != 0 else None
            if k is None:
                continue
            if v in names(k):
                k = _ratio(rest, diff(u, v), v)
            if k is not None and v not in names(k):
                t = "_u"
                got = _anti_core(V(t) if u == f else subst_expr(f, u, V(t)), t)
                if got is not None:
                    return mul(k, subst(got, t, u))
    if len(var) > 1 or var[0][0] == "^":
        for i, f in enumerate(var):     # by parts: a power of v times something that can be integrated again and again
            n = f[2] if f[0] == "^" and f[1] == V(v) else Fr(1) if f == V(v) else None
            if isnum(n) and n.denominator == 1 and 1 <= n <= 12 and len(var) == 2:
                g = var[1 - i]
                if g[0] == "f" and g[1] == "ln":
                    dv, u = f, g
                else:
                    dv, u = g, f
                w = anti(dv, v, depth + 1)
                rest = anti(expand(mul(w, diff(u, v))), v, depth + 1) if w is not None else None
                if rest is not None:
                    return add(mul(u, w), neg(rest))
        wide = expand(x)
        if wide != x:
            return anti(wide, v, depth + 1)
    return None


def _ratio(a, b, v):
    """a/b when it does not depend on v (2x + 2 over x + 1), found by trying it, else None."""
    try:
        k = div(subst(a, v, Fr(3, 7)), subst(b, v, Fr(3, 7)))
    except ValueError:
        return None
    return k if expand(add(a, neg(mul(k, b)))) == 0 else None


def subst_expr(x, part, by):
    if x == part:
        return by
    if isnum(x) or x[0] == "v":
        return x
    if x[0] in "+*":
        return (add if x[0] == "+" else mul)(*[subst_expr(y, part, by) for y in x[1]])
    if x[0] == "^":
        return pow_(subst_expr(x[1], part, by), subst_expr(x[2], part, by))
    return fn(x[1], subst_expr(x[2], part, by))


# ---------------------------------------------------------------- checking a result by trying it
_TRY = (0.37, 0.83, 1.31, 1.9, 0.11, 2.63, 0.59, 3.7, 1.13, 0.23, 5.1, 0.71)


def agree(pairs_at, letters, need=2, tries=24):
    """True when pairs_at(values) gives two equal numbers at `need` points at least, and never two different ones."""
    ok = 0
    letters = sorted(letters)
    for t in range(tries):
        _calc().tick()
        env = {n: _TRY[(t * 5 + i * 7 + t * i) % 12] * (1 + 0.013 * t) * (3 ** ((t + i) % 3 - 1))
               for i, n in enumerate(letters)}
        try:
            a, b = pairs_at(env)
            a, b = float(a), float(b)
        except (ArithmeticError, ValueError, TypeError):
            _calc().tick()
            continue
        if abs(a - b) > 1e-5 * (abs(a) + abs(b)) + 1e-9:
            return False
        ok += 1
        if ok >= need + 2:
            return True
    return ok >= need


def derivative(x, v, order=1):
    M = _calc().M
    out = x
    for _ in range(order):
        out = diff(out, v)
    wide = expand(out)
    out = min((out, wide), key=size)

    def pair(env):
        return value(out, env), M.derivative(lambda t: float(value(x, dict(env, **{v: t}))), env[v], order)
    if not agree(pair, names(x) | {v}):
        raise _no("the derivative could not be checked, so it is not given")
    return out


def antiderivative(x, v):
    out = anti(x, v) or anti(expand(x), v)
    if out is None:
        raise _no("no formula found for that integral (it may not have one). 'integral of f from a to b' gives the "
                  "number")
    d = diff(out, v)
    if not agree(lambda env: (value(d, env), value(x, env)), names(x) | {v}):
        raise _no("the integral could not be checked, so it is not given")
    return out


# ---------------------------------------------------------------- rearranging
def count(x, v):
    if isnum(x):
        return 0
    if x[0] == "v":
        return int(x[1] == v)
    return sum(count(y, v) for y in (x[1] if x[0] in "+*" else x[1:] if x[0] == "^" else x[2:]))


_INVERSE = {"sin": "asin", "cos": "acos", "tan": "atan", "asin": "sin", "acos": "cos", "atan": "tan"}


def _peel(x, t, v):
    """[(v, note)] from x = t, where v stands in x once."""
    note = ""
    many = [t]
    while x != V(v):
        _limit(many[0])
        if x[0] in "+*":
            inside = next(y for y in x[1] if count(y, v))
            rest = [y for y in x[1] if y is not inside]
            many = [add(t, *map(neg, rest)) if x[0] == "+" else div(t, mul(*rest)) for t in many]
            x = inside
        elif x[0] == "^" and count(x[1], v):
            if isnum(x[2]) and x[2].denominator == 1 and x[2].numerator % 2 == 0:
                many = [s for t in many for s in (pow_(t, 1 / x[2]), neg(pow_(t, 1 / x[2])))]
            else:
                many = [pow_(t, div(Fr(1), x[2])) for t in many]
            x = x[1]
        elif x[0] == "^":
            many = [div(fn("ln", t), fn("ln", x[1])) for t in many]
            x = x[2]
        else:
            f = x[1]
            if f in _INVERSE:
                many = [fn(_INVERSE[f], t) for t in many]
                if f in ("sin", "cos", "tan"):
                    note = "the angle between -90 and 90 degrees" if f != "cos" else "the angle between 0 and 180 degrees"
            elif f == "ln":
                many = [pow_(E, t) for t in many]
            elif f in ("log10", "log2"):
                many = [pow_(Fr(10 if f == "log10" else 2), t) for t in many]
            elif f == "abs":
                many = [s for t in many for s in (t, neg(t))]
            else:
                raise _no(f"{f} cannot be undone here")
            x = x[2]
    return many, note


def _coefs(x, v):
    """The coefficients of x as a polynomial in v, lowest first, or None."""
    out = {}
    x = expand(x)
    for t in (x[1] if not isnum(x) and x[0] == "+" else (x,)):
        n, rest = 0, []
        for f in (t[1] if not isnum(t) and t[0] == "*" else (t,)):
            if f == V(v):
                n += 1
            elif not isnum(f) and f[0] == "^" and f[1] == V(v) and isnum(f[2]) and f[2].denominator == 1 and f[2] > 0:
                n += int(f[2])
            elif count(f, v):
                return None
            else:
                rest.append(f)
        out[n] = add(out.get(n, Fr(0)), mul(*rest))
    return [out.get(i, Fr(0)) for i in range(max(out) + 1)]


def _under(x, v, found):
    """The denominators in x that hold v."""
    if isnum(x) or x[0] == "v":
        return found
    if x[0] == "^" and isnum(x[2]) and x[2] < 0 and x[2].denominator == 1 and count(x[1], v):
        found[x[1]] = max(found.get(x[1], 0), int(-x[2]))
    for y in (x[1] if x[0] in "+*" else ()):
        _under(y, v, found)
    return found


def isolate(left, right, v):
    """(formulas for v, note): every branch of left = right solved for v that checks, positive roots first."""
    if not count(left, v) and not count(right, v):
        raise _no(f"there is no {v} in that")
    if count(left, v) + count(right, v) == 1:
        many, note = _peel(left, right, v) if count(left, v) else _peel(right, left, v)
    else:
        whole, note = add(left, neg(right)), ""
        for b, n in _under(whole, v, {}).items():
            whole = add(*[mul(t, pow_(b, Fr(n))) for t in (whole[1] if whole[0] == "+" else (whole,))])
        if count(whole, v) == 1:
            many, note = _peel(whole, Fr(0), v)
        else:
            c = _coefs(whole, v)
            while c and len(c) > 1 and c[-1] == 0:
                c.pop()
            if c and len(c) == 2:
                many = [neg(div(c[0], c[1]))]
            elif c and len(c) == 3:
                root = pow_(add(pow_(c[1], Fr(2)), mul(Fr(-4), c[2], c[0])), HALF)
                many = [div(add(neg(c[1]), s), mul(Fr(2), c[2])) for s in (root, neg(root))]
            else:
                raise _no(f"{v} cannot be put alone on one side here. Give the other letters numbers with 'where' and "
                          "it is solved as numbers")
    letters = (names(left) | names(right)) - {v}
    good = []
    for m in many:
        def pair(env, m=m):
            full = dict(env, **{v: value(m, env)})
            return value(left, full), value(right, full)
        if m not in good and agree(pair, letters, need=2 if letters else 1):
            good.append(m)
    if not good:
        raise _no(f"no formula for {v} that checks was found")
    return good, note
