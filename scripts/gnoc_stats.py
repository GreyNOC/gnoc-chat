"""gnoc_stats.py - statistics, distributions, number theory, money and function-form maths for gnoc_calc.

Models write maths the way a maths library takes it: solve(x^2-5x+6=0, x), integral(x^2, x, 0, 3), ttest([..], [..]).
The calculator only read the worded form, refused every one of those, and the model then did the sum in its head
(2026-12-28). command() reads the function form; FUNCS are plain functions an expression may use.

A result is exact, or numeric and checked, or refused with the reason: never a guess. Standard library only.
"""
import math
import re
from fractions import Fraction as Fr

import gnoc_symbols as X
import gnoc_units as U

MAX_LIST = 5000


def _calc():
    import gnoc_calc
    return gnoc_calc


def _no(why):
    return _calc().CalcError(why)


def _num(v, what):
    if isinstance(v, (U.Q, list, str)):
        raise _no(f"{what} takes plain numbers, without a unit")
    return float(v)


def _int(v, what, low=None, high=None):
    f = Fr(v) if not isinstance(v, (U.Q, list, str)) else None
    if f is None or f.denominator != 1:
        raise _no(f"{what} takes whole numbers")
    n = int(f)
    if (low is not None and n < low) or (high is not None and n > high):
        raise _no(f"{what} takes a whole number from {low if low is not None else 'any'} to {high}")
    return n


def _list(a, what, least=2):
    if not isinstance(a, list) or len(a) < least or len(a) > MAX_LIST:
        raise _no(f"{what} takes a list of {least} to {MAX_LIST} numbers, like [1, 2, 3]")
    return [_num(x, what) for x in a]


def _prob(p, what):
    p = _num(p, what)
    if not 0 < p < 1:
        raise _no(f"{what} takes a probability between 0 and 1")
    return p


# ---------------------------------------------------------------- distributions
def _betacf(a, b, x):
    tiny = 1e-300
    c, d = 1.0, 1 - (a + b) * x / (a + 1)
    d = 1 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 2000):
        _calc().tick()
        for num in (m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m)),
                    -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1))):
            d = 1 + num * d
            d = 1 / (d if abs(d) > tiny else tiny)
            c = 1 + num / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1) < 1e-15:
            return h
    raise _no("that distribution did not settle for these values")


def _betainc(a, b, x):
    """The regularised incomplete beta function."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1) / (a + b + 2):
        return front * _betacf(a, b, x) / a
    return 1 - front * _betacf(b, a, 1 - x) / b


def _gammaq(a, x):
    """The regularised upper incomplete gamma function."""
    if x <= 0:
        return 1.0
    front = math.exp(-x + a * math.log(x) - math.lgamma(a))
    if x < a + 1:
        term = total = 1 / a
        n = a
        for _ in range(100000):
            _calc().tick()
            n += 1
            term *= x / n
            total += term
            if term < total * 1e-16:
                return 1 - total * front
        raise _no("that distribution did not settle for these values")
    b = x + 1 - a
    c, d = 1e300, 1 / b
    h = d
    for i in range(1, 100000):
        _calc().tick()
        an = -i * (i - a)
        b += 2
        d = 1 / (an * d + b or 1e-300)
        c = b + an / c or 1e-300
        h *= d * c
        if abs(d * c - 1) < 1e-15:
            return front * h
    raise _no("that distribution did not settle for these values")


def _df(v, what):
    v = _num(v, what)
    if v <= 0:
        raise _no("degrees of freedom must be above 0")
    return v


def t_two_sided(t, df):
    return _betainc(df / 2, 0.5, df / (df + t * t))


def tcdf(t, df):
    t, df = _num(t, "tcdf"), _df(df, "tcdf")
    tail = t_two_sided(t, df) / 2
    return 1 - tail if t > 0 else tail


def chi2cdf(x, df):
    return 1 - _gammaq(_df(df, "chi2cdf") / 2, _num(x, "chi2cdf") / 2)


def fcdf(x, d1, d2):
    x, d1, d2 = _num(x, "fcdf"), _df(d1, "fcdf"), _df(d2, "fcdf")
    return _betainc(d1 / 2, d2 / 2, d1 * x / (d1 * x + d2)) if x > 0 else 0.0


def _inverse(cdf, p, low, high):
    """The point where a rising distribution function reaches p."""
    while cdf(high) < p:
        high *= 2
        if high > 1e12:
            raise _no("that probability is too close to 1")
    while low < 0 and cdf(low) > p:
        low *= 2
        if low < -1e12:
            raise _no("that probability is too close to 0")
    for _ in range(200):
        mid = (low + high) / 2
        if mid in (low, high):
            break
        low, high = (mid, high) if cdf(mid) < p else (low, mid)
    return (low + high) / 2


def norminv(p, mu=0, sd=1):
    from statistics import NormalDist
    sd = _num(sd, "norminv")
    if sd <= 0:
        raise _no("the standard deviation must be above 0")
    return NormalDist(_num(mu, "norminv"), sd).inv_cdf(_prob(p, "norminv"))


def tinv(p, df):
    df, p = _df(df, "tinv"), _prob(p, "tinv")
    if p == 0.5:
        return 0.0
    if p < 0.5:         # the lower tail keeps its digits; the distribution is symmetric
        return -tinv(1 - p, df)
    return _inverse(lambda t: tcdf(t, df), p, 0.0, 2.0)


def chi2inv(p, df):
    df, p = _df(df, "chi2inv"), _prob(p, "chi2inv")
    return _inverse(lambda x: chi2cdf(x, df), p, 0.0, df + 1)


def _binom(n, k, p, what):
    n, k = _int(n, what, 0, 100000), _int(k, what)
    q = Fr(p) if isinstance(p, (int, Fr)) else Fr(_num(p, what))
    if not 0 <= q <= 1:
        raise _no(f"{what} takes n, k and a probability from 0 to 1")
    return n, k, q


def binompdf(n, k, p):
    n, k, q = _binom(n, k, p, "binompdf")
    if not 0 <= k <= n:
        return 0
    if n <= 200:
        return float(math.comb(n, k) * q ** k * (1 - q) ** (n - k))
    if q in (0, 1):
        return float(k == n * q)
    return math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(q)
                    + (n - k) * math.log(1 - q))


def binomcdf(n, k, p):
    n, k, q = _binom(n, k, p, "binomcdf")
    if k < 0:
        return 0
    if k >= n:
        return 1
    return _betainc(n - k, k + 1, float(1 - q))


def _rate(lam, what):
    lam = _num(lam, what)
    if lam <= 0:
        raise _no("the mean must be above 0")
    return lam


def poissonpdf(k, lam):
    k, lam = _int(k, "poissonpdf", 0, 10 ** 7), _rate(lam, "poissonpdf")
    return math.exp(k * math.log(lam) - lam - math.lgamma(k + 1))


def poissoncdf(k, lam):
    k, lam = _int(k, "poissoncdf", 0, 10 ** 7), _rate(lam, "poissoncdf")
    return _gammaq(k + 1, lam)


def normpdf(x, mu=0, sd=1):
    x, mu, sd = (_num(v, "normpdf") for v in (x, mu, sd))
    if sd <= 0:
        raise _no("the standard deviation must be above 0")
    return math.exp(-((x - mu) / sd) ** 2 / 2) / (sd * math.sqrt(2 * math.pi))


# ---------------------------------------------------------------- samples
def percentile(a, p):
    """Linear interpolation between the sorted values (what spreadsheets and numpy do by default)."""
    if not isinstance(a, list) or not a or len(a) > MAX_LIST or any(isinstance(x, (list, U.Q, str)) for x in a):
        raise _no("percentile takes a list of plain numbers and a percentage: percentile([1, 2, 3], 90)")
    p = Fr(p) if isinstance(p, (int, Fr)) else Fr(_num(p, "percentile"))
    if not 0 <= p <= 100:
        raise _no("the percentage goes from 0 to 100")
    a = sorted(a)
    at = p / 100 * (len(a) - 1)
    i = int(at)
    if at == i:
        return a[i]
    return a[i] + (a[i + 1] - a[i]) * (float(at - i) if isinstance(a[i], float) or isinstance(a[i + 1], float) else at - i)


def _mv(a):
    m = math.fsum(a) / len(a)
    return m, math.fsum((x - m) ** 2 for x in a) / (len(a) - 1)


def _pairs(x, y, what, least=2):
    x, y = _list(x, what, least), _list(y, what, least)
    if len(x) != len(y):
        raise _no(f"{what} takes two lists of the same length, not {len(x)} and {len(y)}")
    (mx, vx), (my, vy) = _mv(x), _mv(y)
    if vx == 0:
        raise _no("every x value is the same")
    return x, y, mx, my, vx, vy, math.fsum((p - mx) * (q - my) for p, q in zip(x, y)) / (len(x) - 1)


def corr(x, y):
    *_, vx, vy, cov = _pairs(x, y, "corr")
    if vy == 0:
        raise _no("every y value is the same, so there is no correlation")
    return max(-1.0, min(1.0, cov / math.sqrt(vx * vy)))


def _g(v):
    return format(v, ".6g")


def _p(p):
    return "p < 1e-15" if p < 1e-15 else f"p = {_g(p)}"


def linreg(x, y):
    x, y, mx, my, vx, vy, cov = _pairs(x, y, "linreg")
    n, b = len(x), cov / vx
    a = my - b * mx
    out = f"y = {_g(a)} {'-' if b < 0 else '+'} {_g(abs(b))}*x, n = {n}"
    if vy == 0:
        return out + " (every y value is the same)"
    r2 = min(1.0, cov * cov / (vx * vy))
    out += f", r = {_g(math.copysign(math.sqrt(r2), b))}, R^2 = {_g(r2)}"
    if n > 2:
        se = math.sqrt(math.fsum((q - a - b * p) ** 2 for p, q in zip(x, y)) / (n - 2) / (vx * (n - 1)))
        if se > 1e-12 * abs(b):
            out += f", standard error of the slope {_g(se)}, two-sided {_p(t_two_sided(b / se, n - 2))} for slope 0"
        else:
            out += " (an exact fit)"
    return out


def _t_line(name, diff, se, df, what):
    if se == 0:
        raise _no("the values do not vary, so there is no t-test")
    t = diff / se
    w = tinv(0.975, df) * se
    return (f"{name}: t = {_g(t)}, df = {_g(df)}, two-sided {_p(t_two_sided(t, df))}; {what} = {_g(diff)}, 95% "
            f"confidence interval {_g(diff - w)} to {_g(diff + w)}")


def ttest(a, b=0):
    """Two lists: Welch's test (no equal-variance assumption). A list and a number: the mean against that number."""
    a = _list(a, "ttest")
    m, v = _mv(a)
    if not isinstance(b, list):
        return _t_line("one-sample t-test", m - _num(b, "ttest"), math.sqrt(v / len(a)), len(a) - 1,
                       "mean minus the given value")
    b = _list(b, "ttest")
    n, w = _mv(b)
    p, q = v / len(a), w / len(b)
    if p + q == 0:
        raise _no("the values do not vary, so there is no t-test")
    df = (p + q) ** 2 / (p * p / (len(a) - 1) + q * q / (len(b) - 1))
    return _t_line("Welch's t-test", m - n, math.sqrt(p + q), df, "difference of the means")


def pairedttest(a, b):
    a, b = _list(a, "pairedttest"), _list(b, "pairedttest")
    if len(a) != len(b):
        raise _no("a paired test takes two lists of the same length")
    m, v = _mv([p - q for p, q in zip(a, b)])
    return _t_line("paired t-test", m, math.sqrt(v / len(a)), len(a) - 1, "mean difference")


def ci(a, level=95):
    a, level = _list(a, "ci"), _num(level, "ci")
    level = level / 100 if level > 1 else level
    if not 0 < level < 1:
        raise _no("the confidence level goes from 0 to 100 percent")
    m, v = _mv(a)
    w = tinv(0.5 + level / 2, len(a) - 1) * math.sqrt(v / len(a))
    return f"mean {_g(m)}, {_g(level * 100)}% confidence interval {_g(m - w)} to {_g(m + w)} (t, n = {len(a)})"


def chi2test(t, expected=None):
    """A table of counts tests independence; a list of counts tests the fit (even, or against the expected list)."""
    if isinstance(t, list) and t and all(isinstance(r, list) for r in t):
        rows = [_list(r, "chi2test") for r in t]
        if len(rows) < 2 or len({len(r) for r in rows}) != 1:
            raise _no("chi2test takes a table with at least 2 rows of the same length")
        total = math.fsum(map(math.fsum, rows))
        cols = [math.fsum(c) for c in zip(*rows)]
        if total <= 0 or min(cols) <= 0 or min(map(math.fsum, rows)) <= 0:
            raise _no("every row and column needs a count")
        pairs = [(o, math.fsum(r) * c / total) for r in rows for o, c in zip(r, cols)]
        df = (len(rows) - 1) * (len(cols) - 1)
    else:
        obs = _list(t, "chi2test")
        exp = _list(expected, "chi2test") if expected is not None else [math.fsum(obs) / len(obs)] * len(obs)
        if len(obs) != len(exp) or min(exp) <= 0 or abs(math.fsum(exp) - math.fsum(obs)) > 1e-6 * math.fsum(exp):
            raise _no("the expected counts need the same length and the same total as the observed ones")
        pairs, df = list(zip(obs, exp)), len(obs) - 1
    if min(o for o, _ in pairs) < 0:
        raise _no("counts cannot be negative")
    x = math.fsum((o - e) ** 2 / e for o, e in pairs)
    small = sum(e < 5 for _, e in pairs)
    return (f"chi-squared = {_g(x)}, df = {df}, {_p(_gammaq(df / 2, x / 2))}"
            + (f" ({small} expected count(s) under 5: the p-value is rough)" if small else ""))


# ---------------------------------------------------------------- whole numbers
def powmod(a, b, m):
    a, b, m = _int(a, "powmod"), _int(b, "powmod"), _int(m, "powmod")
    if m < 1:
        raise _no("the modulus must be 1 or more")
    try:
        return pow(a, b, m)
    except ValueError:
        raise _no(f"{a} has no inverse modulo {m}") from None


def _factors(n):
    """{prime: power}, from the calculator's own factor()."""
    out = {}
    for part in str(_calc()._factor(n)).split("*"):
        p, _, k = part.strip().partition("^")
        if p.isdigit() and int(p) > 1:
            out[int(p)] = out.get(int(p), 0) + int(k or 1)
    if math.prod(p ** k for p, k in out.items()) != n:
        raise _no("that number is too large to factor here")
    return out


def totient(n):
    n = _int(n, "totient", 1, 10 ** 30)
    return n if n == 1 else math.prod((p - 1) * p ** (k - 1) for p, k in _factors(n).items())


def divisors(n):
    n = _int(n, "divisors", 1, 10 ** 30)
    out = [1]
    for p, k in (_factors(n) if n > 1 else {}).items():
        out = [d * p ** i for d in out for i in range(k + 1)]
        if len(out) > 2000:
            raise _no("that number has more than 2000 divisors")
    return sorted(out)


def fib(n):
    a, b = 0, 1
    for _ in range(_int(n, "fib", 0, 20000)):
        a, b = b, a + b
    return a


def to_base(n, base):
    n, base = _int(n, "to_base"), _int(base, "to_base", 2, 36)
    if n.bit_length() > 4096:
        raise _no("that number is too large to write out")
    out, left = "", abs(n)
    while left:
        left, d = divmod(left, base)
        out = "0123456789abcdefghijklmnopqrstuvwxyz"[d] + out
    return ("-" if n < 0 else "") + (out or "0")


# ---------------------------------------------------------------- money
def pmt(rate, n, principal):
    """The level payment per period that clears a loan."""
    r, n, p = _num(rate, "pmt"), _int(n, "pmt", 1, 100000), _num(principal, "pmt")
    if r <= -1:
        raise _no("the rate per period must be above -100%")
    return p / n if r == 0 else p * r / -math.expm1(-n * math.log1p(r))


def loan(principal, yearly, years):
    """The monthly payment on a loan: the amount, the yearly rate (6% or 0.06) and the years."""
    if _num(yearly, "loan") >= 1:
        raise _no("write the yearly rate as 6% or 0.06")
    months = _num(years, "loan") * 12
    if abs(months - round(months)) > 1e-9:
        raise _no("the years must come to whole months")
    return pmt(_num(yearly, "loan") / 12, round(months), principal)


def npv(rate, *flows):
    """The first amount is today's (period 0), the next one is a period later."""
    flows = flows[0] if len(flows) == 1 and isinstance(flows[0], list) else list(flows)
    flows, r = _list(flows, "npv", 1), _num(rate, "npv")
    if r <= -1:
        raise _no("the rate must be above -100%")
    return math.fsum(f / (1 + r) ** i for i, f in enumerate(flows))


def irr(*flows):
    flows = _list(flows[0] if len(flows) == 1 and isinstance(flows[0], list) else list(flows), "irr")
    grid = [-0.99 + k * 0.01 for k in range(200)] + [1.01 * 1.1 ** k for k in range(60)]
    ys = [npv(r, flows) for r in grid]
    ends = [(a, b) for a, b, p, q in zip(grid, grid[1:], ys, ys[1:]) if p * q < 0 or p == 0]
    if len(ends) != 1:
        raise _no("these cash flows have " + ("several rates of return" if ends else "no rate of return between -99% and "
                                              "30,000%") + "; use npv(rate, ...) instead")
    a, b = ends[0]
    rising = npv(a, flows) < 0
    for _ in range(200):
        mid = (a + b) / 2
        if mid in (a, b):
            break
        a, b = (mid, b) if (npv(mid, flows) < 0) == rising else (a, mid)
    return a if npv(a, flows) == 0 else (a + b) / 2


def compound(principal, rate, years, per_year=1):
    k = _int(per_year, "compound", 1, 1000000)
    return _num(principal, "compound") * (1 + _num(rate, "compound") / k) ** (k * _num(years, "compound"))


# ---------------------------------------------------------------- matrices
def _square(m):
    return _calc().M._matrix(m, True)


def rank(m):
    a = _calc().M._matrix(m)
    r = 0
    for col in range(len(a[0])):
        piv = next((i for i in range(r, len(a)) if a[i][col]), None)
        if piv is None:
            continue
        a[r], a[piv] = a[piv], a[r]
        for i in range(r + 1, len(a)):
            k = a[i][col] / a[r][col]
            a[i] = [x - k * y for x, y in zip(a[i], a[r])]
        r += 1
        if r == len(a):
            break
    return r


def eig(m):
    """Eigenvalues: the roots of the exact characteristic polynomial."""
    M = _calc().M
    a = _square(m)
    n = len(a)
    if n > 8:
        raise _no("eigenvalues are worked out up to 8 by 8")
    coef, cur = [Fr(1)], [r[:] for r in a]          # Faddeev-LeVerrier
    for k in range(1, n + 1):
        c = -sum(cur[i][i] for i in range(n)) / k
        coef.append(c)
        cur = [[x + (c if i == j else 0) for j, x in enumerate(r)] for i, r in enumerate(cur)]
        cur = [[sum(a[i][t] * cur[t][j] for t in range(n)) for j in range(n)] for i in range(n)]
    roots = M._poly_roots(M.Poly(coef[::-1]))
    return "eigenvalues " + ", ".join(M._num(r) for r in roots) + (
        f" ({n} by {n}: a repeated one is listed once)" if len(roots) < n else "")


# used inside any expression
FUNCS = {
    "norminv": norminv, "normpdf": normpdf, "tcdf": tcdf, "tinv": tinv, "chi2cdf": chi2cdf, "chi2inv": chi2inv,
    "fcdf": fcdf, "binompdf": binompdf, "binomcdf": binomcdf, "poissonpdf": poissonpdf, "poissoncdf": poissoncdf,
    "percentile": percentile, "corr": corr, "powmod": powmod, "modinv": lambda a, m: powmod(a, -1, m),
    "totient": totient, "divisors": divisors, "fib": fib, "pmt": pmt, "loan": loan, "npv": npv, "irr": irr, "compound": compound,
    "rank": rank, "trace": lambda m: sum(r[i] for i, r in enumerate(_square(m))),
}
# answered in words, so they stand alone and are never part of a larger sum
SAID = {
    "linreg": linreg, "ttest": ttest, "pairedttest": pairedttest, "ci": ci, "chi2test": chi2test, "eig": eig,
    "eigenvalues": eig, "to_base": to_base, "hex": lambda n: "0x" + to_base(n, 16) if n >= 0 else "-0x" + to_base(-n, 16),
    "bin": lambda n: "0b" + to_base(n, 2) if n >= 0 else "-0b" + to_base(-n, 2),
}


# ---------------------------------------------------------------- polynomials with exact coefficients, lowest first
def _trim(p):
    while len(p) > 1 and p[-1] == 0:
        p.pop()
    return p


def _padd(a, b):
    n = max(len(a), len(b))
    return _trim([(a[i] if i < len(a) else Fr(0)) + (b[i] if i < len(b) else Fr(0)) for i in range(n)])


def _pmul(a, b):
    if len(a) + len(b) > 80:
        raise _no("the formula gets too long")
    out = [Fr(0)] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] += x * y
    return _trim(out)


def _pdiv(a, b):
    a, q = a[:], [Fr(0)] * max(1, len(a) - len(b) + 1)
    while len(a) >= len(b) and a != [0]:
        k, s = a[-1] / b[-1], len(a) - len(b)
        q[s] = k
        for i, y in enumerate(b):
            a[i + s] -= k * y
        a = _trim(a[:-1] or [Fr(0)])
    return _trim(q), a


def _pgcd(a, b):
    while b != [0]:
        a, b = b, _pdiv(a, b)[1]
    return [x / a[-1] for x in a]


def _fraction(x, v):
    """A formula in v as (numerator, denominator) polynomials, or None when it is not one."""
    if X.isnum(x):
        return [x], [Fr(1)]
    if x[0] == "v":
        return ([Fr(0), Fr(1)], [Fr(1)]) if x == X.V(v) else None
    if x[0] in "+*":
        out = None
        for part in x[1]:
            got = _fraction(part, v)
            if got is None:
                return None
            if out is None:
                out = got
            elif x[0] == "*":
                out = _pmul(out[0], got[0]), _pmul(out[1], got[1])
            else:
                out = _padd(_pmul(out[0], got[1]), _pmul(got[0], out[1])), _pmul(out[1], got[1])
        return out
    if x[0] == "^" and X.isnum(x[2]) and x[2].denominator == 1 and abs(x[2]) <= 40:
        got = _fraction(x[1], v)
        if got is None or (x[2] < 0 and got[0] == [0]):
            return None
        a, b = got if x[2] >= 0 else got[::-1]
        p = q = [Fr(1)]
        for _ in range(abs(int(x[2]))):
            p, q = _pmul(p, a), _pmul(q, b)
        return p, q
    return None


def _poly_x(p, v):
    return X.add(*[X.mul(p[i], X.pow_(X.V(v), Fr(i))) for i in reversed(range(len(p)))])


def _same(a, b):
    return X.agree(lambda env: (X.value(a, env), X.value(b, env)), X.names(a) | X.names(b))


def _ordered(x, squares=False):
    """The same formula with every product in one order, so a*b and b*a add up; squares also reads sin^2 as 1 - cos^2."""
    if X.isnum(x) or x[0] == "v":
        return x
    if x[0] == "+":
        return X.add(*[_ordered(t, squares) for t in x[1]])
    if x[0] == "*":
        return X.mul(*sorted((_ordered(t, squares) for t in x[1]), key=lambda t: (not X.isnum(t), repr(t))))
    if x[0] == "f":
        return X.fn(x[1], _ordered(x[2], squares))
    b, p = _ordered(x[1], squares), _ordered(x[2], squares)
    if squares and p == 2 and not X.isnum(b) and b[:2] == ("f", "sin"):
        return X.add(Fr(1), X.neg(X.pow_(X.fn("cos", b[2]), Fr(2))))
    return X.pow_(b, p)


def _expanded(f):
    wide = X.expand(f)
    tidy = _ordered(wide)
    return tidy if X.size(tidy) < X.size(wide) else wide


def simplify(f):
    best = [f, _expanded(f), _ordered(X.expand(_ordered(f, True)))]
    free = X.names(f)
    if len(free) == 1:
        v = next(iter(free))
        got = _fraction(f, v)
        if got and got[1] != [0]:
            g = _pgcd(*got) if got[0] != [0] else got[1]
            n, d = _pdiv(got[0], g)[0], _pdiv(got[1], g)[0]
            n, d = [x / d[-1] for x in n], [x / d[-1] for x in d]
            out = X.div(_poly_x(n, v), _poly_x(d, v)) if len(d) > 1 else _poly_x(n, v)
            if len(g) > 1 and len(got[1]) > 1 and _same(f, out):
                return out          # a factor cancelled: that is the answer, however long it is
            best.append(out)
    for out in sorted(best, key=X.size):
        if _same(f, out):
            return out
    raise _no("the simplified form could not be checked, so it is not given")


def _small_divisors(n):
    n = abs(n)
    if n > 10 ** 9:
        raise _no("the coefficients are too large to factor")
    return [d for i in range(1, math.isqrt(n) + 1) if n % i == 0 for d in {i, n // i}]


def factor_poly(f):
    """Every rational root taken out; what is left over is said to be left over."""
    free = X.names(f)
    if len(free) != 1:
        raise _no("factoring takes a polynomial in one letter, like factor(x^2 - 5x + 6)")
    v = next(iter(free))
    got = _fraction(f, v)
    if got is None or len(got[1]) > 1:
        raise _no("factoring takes a polynomial in one letter, like factor(x^2 - 5x + 6)")
    p = [x / got[1][0] for x in got[0]]
    lcm = math.lcm(*[x.denominator for x in p])
    ints = [int(x * lcm) for x in p]
    g = math.gcd(*ints) * (-1 if ints[-1] < 0 else 1)
    k, p, parts = Fr(g, lcm), [Fr(x // g) for x in ints], []

    def take(num, den):
        nonlocal p
        times = 0
        while len(p) > 1:
            q, r = _pdiv(p, [Fr(-num), Fr(den)])
            if r != [0]:
                break
            p, times = q, times + 1
        if times:
            parts.append((_poly_x([Fr(-num), Fr(den)], v), times))
    take(0, 1)
    if len(p) > 1:
        for den in sorted(_small_divisors(int(p[-1]))):
            for num in sorted(_small_divisors(int(p[0]))):
                _calc().tick()
                if math.gcd(num, den) == 1:
                    take(num, den)
                    take(-num, den)
    k *= p[0] if len(p) == 1 else 1
    if len(p) > 1:
        parts.append((_poly_x(p, v), 1))
    if not _same(f, X.mul(k, *[X.pow_(b, Fr(t)) for b, t in parts])):
        raise _no("the factors could not be checked, so they are not given")
    if len(parts) == 1 and parts[0][1] == 1 and k == 1:
        out = X.show(parts[0][0])
    else:
        out = "*".join(([X.show(k)] if k != 1 else []) + [
            (X.show(b) if b == X.V(v) else f"({X.show(b)})") + (f"^{t}" if t > 1 else "") for b, t in parts])
    if len(p) > 4:
        out += "  (the last factor has no rational root, but it may still split further)"
    elif len(p) > 2:
        out += "  (the last factor does not split over the fractions)" if len(parts) > 1 else \
            "  (it does not split over the fractions)"
    return out


# ---------------------------------------------------------------- limits, series, extremes, differential equations
def _side(g, at):
    """The limit of g(at(h)) as h shrinks to 0: a number, +-inf, or None when it does not settle."""
    def val(h):
        try:
            y = g(at(h))
            return y if y == y else None
        except OverflowError:
            return math.inf
        except (ArithmeticError, ValueError, TypeError):
            _calc().tick()
            return None
    row, diag = [], []
    for i in range(11):         # Neville's extrapolation to h = 0, before rounding takes over
        h = 0.1 / 2 ** i
        y = val(h)
        if y is None or math.isinf(y):
            row, diag = [], []
            continue
        new = [y]
        for j, old in enumerate(row, 1):
            new.append(new[j - 1] + (new[j - 1] - old) / (2 ** j - 1))
        row = new
        diag.append(new[-1])
    best, err = None, math.inf
    for a, b, c in zip(diag, diag[1:], diag[2:]):
        e = max(abs(c - b), abs(b - a))
        if e < err:
            best, err = c, e
    if best is not None and err <= 1e-8 * (1 + abs(best)):
        return best
    far = [val(10.0 ** -k) for k in (2, 4, 6, 9, 12)]
    if None not in far and len({y > 0 for y in far}) == 1 and all(
            abs(b) >= 3 * abs(a) or math.isinf(b) for a, b in zip(far, far[1:])):
        return math.copysign(math.inf, far[0])
    return _slow_side(val, at)


def _slow_side(val, at):
    """A side that settles like sqrt(h) or h*ln(h), or runs off like ln(h): too slow for the method above. A tiny h
    alone proves nothing (1 - cos(h) is 0 there), so the ordinary distances must be heading to the same place."""
    near = [val(10.0 ** -k) for k in range(2, 8)]
    if None in near or any(math.isinf(y) for y in near):
        return None
    ends = []
    for a, b, c in zip(near[1:], near[2:], near[3:]):       # Aitken: exact when the gap shrinks by a fixed factor
        if b == a or not 0 < (c - b) / (b - a) < 0.7:
            break
        ends.append(c - (c - b) ** 2 / ((c - b) - (b - a)))
    if len(ends) == 3 and max(ends) - min(ends) <= 1e-9 * (1 + abs(ends[-1])):
        return 0.0 if abs(ends[-1]) < 1e-9 else ends[-1]
    if at(1e-200) == at(1e-100):                            # the point is not 0: h is lost beside it
        return None
    deep = [val(10.0 ** -k) for k in (40, 80, 120, 160, 200)]
    if None in deep or any(math.isinf(y) for y in deep):
        return None
    end = deep[-1]
    gaps = [abs(y - end) for y in near]
    if max(deep) - min(deep) <= 1e-12 * (1 + abs(end)):
        return end if all(b < a for a, b in zip(gaps, gaps[1:])) and gaps[-1] < gaps[0] / 1000 else None
    steps = [(b - a) / 40 for a, b in zip(deep, deep[1:])] + [(near[-1] - near[-3]) / 2]
    if min(map(abs, steps)) > 1e-6 and max(steps) - min(steps) <= 1e-3 * abs(steps[0]):
        return math.copysign(math.inf, steps[0])            # the same step for every factor of ten: a logarithm
    return None


def limit(g, a, side=""):
    def word(v):
        if math.isinf(v):
            return ("-" if v < 0 else "") + "infinity"
        near = Fr(v).limit_denominator(100)         # worked out numerically, to about 8 digits
        return str(near) if abs(float(near) - v) <= 1e-8 * (1 + abs(v)) else "≈ " + format(v, ".8g")
    if math.isinf(a):
        got = _side(g, (lambda h: 1 / h) if a > 0 else (lambda h: -1 / h))
        if got is None:
            raise _no("the limit did not settle: it may not exist, or it settles too slowly to be sure of")
        return word(got)
    left = _side(g, lambda h: a - h) if side != "+" else None
    right = _side(g, lambda h: a + h) if side != "-" else None
    if side:
        got = right if side == "+" else left
        if got is None:
            raise _no("the limit from that side did not settle")
        return word(got)
    if left is None and right is None:
        raise _no("the limit did not settle: it may not exist, or it settles too slowly to be sure of")
    if left is None or right is None:
        return (f"{word(right if left is None else left)} from the {'right' if left is None else 'left'} only (from the "
                "other side it is not defined or did not settle)")
    if left == right or (not math.isinf(left) and not math.isinf(right)
                         and abs(left - right) <= 1e-7 * (1 + abs(left))):
        return word(right)
    return f"does not exist: {word(left)} from the left, {word(right)} from the right"


def taylor(f, v, a, n):
    M = _calc().M
    terms = []
    base = X.V(v) if a == 0 else X.add(X.V(v), Fr(-a))
    d = f
    for k in range(n + 1):
        if k:
            d = X.derivative(d, v)
        c = M._tidy(float(X.value(d, {v: a if a else 0})))
        near = Fr(c).limit_denominator(1000)
        c = (near if abs(float(near) - c) <= 1e-11 * (1 + abs(c)) else Fr(c)) / math.factorial(k)
        if c:
            body = "" if k == 0 else (X.show(base) if a == 0 else f"({X.show(base)})") + (f"^{k}" if k > 1 else "")
            size = X.show(abs(c)) if c.denominator <= 10 ** 9 else format(float(abs(c)), ".10g")
            terms.append(("-" if c < 0 else "+", size if not body else body if abs(c) == 1 else f"{size}*{body}"))
    if not terms:
        return f"0 up to order {n}"
    out = ("-" if terms[0][0] == "-" else "") + terms[0][1] + "".join(f" {s} {t}" for s, t in terms[1:])
    return f"{out} + terms of order {n + 1} and up"


def extreme(g, v, least, low=None, high=None):
    c = _calc()
    bounded = low is not None
    lo, hi = (low, high) if bounded else (-1000.0, 1000.0)
    if not lo < hi or math.isinf(lo) or math.isinf(hi):
        raise _no("give a finite range, lowest first")

    def f(x):
        try:
            y = float(g(x))
            return (y if least else -y) if math.isfinite(y) else math.inf
        except (ArithmeticError, ValueError, TypeError):
            c.tick()
            return math.inf
    grid = [lo + (hi - lo) * k / 2000 for k in range(2001)]
    if not bounded:
        grid = sorted(set(grid + [k / 100 for k in range(-1000, 1001)]))
    ys = [f(x) for x in grid]
    i = min(range(len(grid)), key=ys.__getitem__)
    word = "minimum" if least else "maximum"
    if ys[i] == math.inf:
        raise _no("the function has no value in that range")
    if not bounded and i in (0, len(grid) - 1):
        return f"no {word} found between -1000 and 1000: it is still going {'down' if least else 'up'} at the edge"
    a, b = grid[max(0, i - 1)], grid[min(len(grid) - 1, i + 1)]
    r = (math.sqrt(5) - 1) / 2
    for _ in range(80):
        p, q = b - r * (b - a), a + r * (b - a)
        a, b = (a, q) if f(p) <= f(q) else (p, b)
    x, y = min(((x, f(x)) for x in ((a + b) / 2, grid[i])), key=lambda t: t[1])
    near = float(Fr(x).limit_denominator(1000))     # flat at the bottom, so x is known to about 8 digits
    if abs(near - x) < 1e-6 * (1 + abs(x)) and f(near) <= y + 1e-13 * (1 + abs(y)):
        x, y = near, f(near)
    y = c.M._tidy(y if least else -y)
    return (f"{word} {c.fmt(y)} at {v} = {format(x, '.6g')} (numeric search from {c.fmt(lo)} to {c.fmt(hi)}"
            + (")" if bounded else "; give a range to look elsewhere)"))


def ode(f, x0, y0, x1):
    """y(x1) for y' = f(x, y), y(x0) = y0: fourth-order Runge-Kutta, steps halved until two runs agree."""
    last = None
    for n in (64, 128, 256, 512, 1024, 2048, 4096):
        h, x, y = (x1 - x0) / n, x0, y0
        for i in range(n):
            _calc().tick()
            try:
                k1 = f(x, y)
                k2 = f(x + h / 2, y + h * k1 / 2)
                k3 = f(x + h / 2, y + h * k2 / 2)
                k4 = f(x + h, y + h * k3)
                y += h * (k1 + 2 * k2 + 2 * k3 + k4) / 6
            except OverflowError:
                y = math.inf
                break
            x = x0 + (i + 1) * h
        if not math.isfinite(y):
            break
        if last is not None and abs(y - last) <= 1e-10 * (1 + abs(y)):
            return y
        last = y
    raise _no("the solution did not settle: it may blow up before that point")


# ---------------------------------------------------------------- the function form
_CALL = re.compile(r"([A-Za-z_]\w*)\s*\((.*)\)", re.S)
_NAME = re.compile(r"[A-Za-z_]\w*")
_MOD = re.compile(r"\(?\s*(\d+)\s*(?:\^|\*\*)\s*(\d+)\s*\)?\s*(?:mod|%)\s*(\d+)", re.I)
_ALIAS = {"integrate": "integral", "diff": "derivative", "differentiate": "derivative", "d": "", "series": "taylor",
          "minimise": "minimize", "maximise": "maximize", "lim": "limit", "root": "", "roots": "solve", "nsolve": "solve",
          "factorise": "factor", "factorize": "factor", "simplified": ""}
_FORMS = {"solve", "integral", "derivative", "limit", "simplify", "expand", "factor", "taylor", "minimize", "maximize",
          "ode"}


def _whole_call(text):
    """(name, [arguments]) when the text is one function call and nothing else."""
    m = _CALL.fullmatch(text.strip())
    if not m:
        return None
    depth = 0
    for ch in m.group(2):
        depth += (ch in "([{") - (ch in ")]}")
        if depth < 0:
            return None             # f(a) + g(b)
    return (m.group(1).lower(), _calc().M._split(m.group(2), ",")) if depth == 0 else None


def _unwrap(a):
    return a[1:-1].strip() if len(a) > 1 and a[0] + a[-1] in ("[]", "()", "{}") else a


def _bound(text, env, run):
    return _calc().M._limit(text, env, run)


def command(text, env, run):
    """The answer to a function-form request, or None when the text is not one."""
    c = _calc()
    m = _MOD.fullmatch(text.strip())
    if m:
        return powmod(*(int(x) for x in m.groups()))
    got = _whole_call(text)
    if not got:
        return None
    name, args = got
    name = _ALIAS.get(name, name)
    if name in SAID and args:
        try:
            return SAID[name](*[run.value(a, env) for a in args])
        except TypeError:
            raise _no(f"{name} was given the wrong number or kind of values") from None
    if name not in _FORMS or not args:
        return None
    args = [re.sub(r"(?<![<>=!])==(?!=)", "=", a) for a in args]
    if name == "solve":
        return _solve(args, env, run)
    if name == "ode":
        return _ode(args, env, run)
    if name == "factor" and len(args) == 1 and not re.search(r"[A-Za-z]", args[0]):
        return None                 # factor(360) is a whole number's
    body, rest = args[0], args[1:]
    if len(rest) == 1 and rest[0][:1] in "([" and name == "integral":     # integral(x^2, (x, 0, 3))
        rest = c.M._split(_unwrap(rest[0]), ",")
    if name in ("simplify", "expand", "factor"):
        f = _read(body, env)
        if name == "factor":
            return factor_poly(f)
        out = simplify(f) if name == "simplify" else _expanded(f)
        if not _same(f, out):
            raise _no("the result could not be checked, so it is not given")
        return X.show(out)
    free = X.names(_read(body, env)) if name in ("derivative", "taylor") else None
    v = rest.pop(0) if rest and _NAME.fullmatch(rest[0]) and not re.fullmatch(r"inf(?:inity)?|oo|pi|e", rest[0], re.I) \
        else None
    if name == "derivative":
        f = _read(body, env)
        v = v or _only(free)
        n = _int(run.value(rest[0], env), "the order of a derivative", 1, 6) if rest else 1
        for _ in range(n):
            f = X.derivative(f, v)
        return X.show(f)
    if name == "integral" and not rest:
        f = _read(body, env)
        return X.show(X.antiderivative(f, v or _only(X.names(f)))) + " + C"
    if name == "taylor":
        a = run.value(rest[0], env) if rest else 0
        n = _int(run.value(rest[1], env), "the order of a series", 0, 8) if len(rest) > 1 else 4
        return taylor(_read(body, env), v or _only(free), Fr(a) if not isinstance(a, float) else Fr(a), n)
    tree, src = run.parse(body, env, variables=True)
    x = c.M._one_var(tree, env, v or "x")

    def g(t):
        return c.M._float(run.walk(tree, src, dict(env, **{x: t})), "that")
    if name == "integral":
        if len(rest) != 2:
            raise _no("write integral(x^2, x) or integral(x^2, x, 0, 3)")
        return c.M._tidy(c.M.integrate(g, _bound(rest[0], env, run), _bound(rest[1], env, run)))
    if name == "limit":
        if not rest:
            raise _no("write limit(sin(x)/x, x, 0)")
        at, side = rest[0], (rest[1].strip("'\" ").lower() if len(rest) > 1 else "")
        side = {"right": "+", "left": "-", "above": "+", "below": "-"}.get(side, side)
        if side not in ("", "+", "-"):
            raise _no("the side of a limit is left or right")
        return limit(g, _bound(at, env, run), side)
    if len(rest) not in (0, 2):
        raise _no(f"write {name}(x^2 - 4x, x) or {name}(x^2 - 4x, x, 0, 10)")
    return extreme(g, x, name == "minimize", *[_bound(r, env, run) for r in rest])


def _only(free):
    if len(free) != 1:
        raise _no("with respect to which letter? Give it as the second value, like (x^2*y, x)")
    return next(iter(free))


def _read(text, env):
    f = X.read(text)
    for n, val in env.items():
        if isinstance(val, (U.Q, list, str)):
            raise _no("a formula takes plain numbers for its letters")
        f = X.subst(f, n, Fr(val))
    return f


def _solve(args, env, run):
    parts = []
    for a in args:
        eq = re.fullmatch(r"Eq\s*\((.*)\)", a, re.S)
        if eq:
            two = _calc().M._split(eq.group(1), ",")
            parts.append(" = ".join(two))
        elif a[:1] in "[{" or (a[:1] == "(" and "," in a and a[-1:] == ")"):
            parts += _calc().M._split(_unwrap(a), ",")
        else:
            parts.append(a)
    want = []
    while len(parts) > 1 and _NAME.fullmatch(parts[-1]):
        want.insert(0, parts.pop())
    return _calc().M.solve(", ".join(parts) + (" for " + ", ".join(want) if want else ""), env, run)


def _ode(args, env, run):
    how = "write ode(y' = -2*y, y(0) = 1, x = 3)"
    if len(args) != 3:
        raise _no(how)
    eq = re.fullmatch(r"\s*([A-Za-z])\s*(?:'|’)?\s*=\s*(.+)|\s*d([A-Za-z])\s*/\s*d[A-Za-z]\s*=\s*(.+)", args[0], re.S)
    start = re.fullmatch(r"\s*([A-Za-z])\s*\(([^()]+)\)\s*=\s*(.+)", args[1])
    if not eq or not start:
        raise _no(how)
    y, rhs = (eq.group(1), eq.group(2)) if eq.group(1) else (eq.group(3), eq.group(4))
    if start.group(1) != y:
        raise _no(how)
    end = re.fullmatch(r"\s*(?:([A-Za-z])\s*=\s*)?(.+)", args[2])
    tree, src = run.parse(rhs, env, variables=True)
    other = sorted(set(_calc().M._unknowns([tree], env)) - {y})
    if len(other) > 1:
        raise _no("give every letter but the two of the equation a value")
    x = other[0] if other else end.group(1) or "x"

    def f(a, b):
        return _calc().M._float(run.walk(tree, src, dict(env, **{x: a, y: b})), "a differential equation")
    x0, y0, x1 = (_num(run.value(s, env), "ode") for s in (start.group(2), start.group(3), end.group(2)))
    return f"{y}({_calc().fmt(Fr(x1).limit_denominator(10 ** 9))}) ≈ {format(ode(f, x0, y0, x1), '.10g')} (numeric)"
