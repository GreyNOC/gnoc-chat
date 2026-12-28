#!/usr/bin/env python3
"""The second half of the calculator (gnoc_stats): statistics, algebra, calculus, number theory, money. Known values,
the same values from scipy and sympy where those are installed, and refusals instead of guesses.

    python3 -m unittest test_gnoc_math_20261228
"""
import os
import random
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_calc as C  # noqa: E402
import gnoc_stats as S  # noqa: E402

try:
    from scipy import stats as SP
except ImportError:
    SP = None
try:
    import sympy
except ImportError:
    sympy = None


def ask(text):
    return C.t_calc(None, text)


class Answers(unittest.TestCase):
    def has(self, text, *want):
        got = ask(text)
        for w in want:
            self.assertRegex(got, w, text)
        self.assertNotIn("refused", got, text)

    def test_the_forms_a_model_writes(self):
        self.has("solve(x^2 - 5x + 6 = 0, x)", r"\b2\b", r"\b3\b")
        self.has("limit(sin(x)/x, x, 0)", r"[:=] 1\b")
        self.has("derivative(x^3 + 2x, x)", r"3")
        self.has("integral(x^2, x, 0, 3)", r"\b9\b")
        self.has("limit(ln(x), x, 0)", r"[:=] -infinity from the right only")
        self.has("limit(x*ln(x), x, 0)", r"[:=] 0 from the right only")
        self.has("limit(sqrt(x-1), x, 1)", r"[:=] 0 from the right only")
        self.has("limit(x^x, x, 0)", r"[:=] 1 from the right only")
        self.has("limit(ln(x), x, inf)", r"[:=] infinity")
        self.has("factor(x^2-4)", r"x - 2", r"x \+ 2")
        self.has("expand((x+1)^2)", r"2")
        self.has("simplify((x^2-1)/(x-1))", r"x \+ 1")
        self.has("simplify(sin(x)^2 + cos(x)^2)", r"[:=] 1\b")
        self.has("minimize(x^2 - 4x + 7, x)", r"\b3\b", r"\b2\b")

    def test_number_theory_is_exact(self):
        self.has("3^200 mod 13", r"\b9\b")
        self.assertEqual(S.powmod(7, 10 ** 30, 10 ** 9 + 7), pow(7, 10 ** 30, 10 ** 9 + 7))
        self.has("modinv(3, 11)", r"\b4\b")
        self.has("fib(100)", "354224848179261915075")
        self.has("hex(255)", r"(?i)ff")
        self.assertEqual(S.totient(360), 96)
        self.assertEqual(S.divisors(28), [1, 2, 4, 7, 14, 28])

    def test_money(self):
        self.assertAlmostEqual(float(S.pmt(0.05 / 12, 360, 200000)), 1073.64, places=2)
        self.has("loan(200000, 5%, 30)", r"1073\.64")
        self.assertAlmostEqual(float(S.irr(-1000, 500, 500, 500)), 0.2337519, places=5)
        self.assertAlmostEqual(float(S.npv(0.1, -1000, 500, 500, 500)), 243.42599, places=4)

    def test_linear_algebra(self):
        self.has("eig([[2,0],[0,3]])", r"\b2\b", r"\b3\b")
        self.assertEqual(S.rank([[1, 2], [2, 4]]), 1)

    def test_what_it_cannot_do_is_refused_not_guessed(self):
        for t in ("limit(1/x, x, 0)", "modinv(2, 4)", "ttest([1], [2])", "corr([1,1,1], [1,2,3])", "limit(sin(1/x), x, 0)",
                  "limit(1/ln(x), x, 0)", "limit((1-cos(x))/x^2 + sqrt(x), x, 0)", "limit(sin(ln(x)), x, 0)",
                  "loan(1000, 6, 1)",
                  "irr(100, 100)", "norminv(1.5)", "fib(-1)", "solve(", "expand(__import__('os'))",
                  "taylor(e^x, x, 0, 9999)", "powmod(2, -1, 4)", "eig([[1,2,3]])", "ode(y' = y)"):
            got = ask(t)
            self.assertRegex(got, r"(?i)refused|does not exist|no limit|undefined", t)

    def test_hostile_input_ends_quickly(self):
        import time
        for t in ("9^9^9^9 mod 7", "divisors(" + "9" * 60 + ")", "expand((x+1)^100000)", "fib(10^12)", "(" * 5000,
                  "binomcdf(10^15, 10^14, 0.5)"):
            t0 = time.monotonic()
            ask(t)
            self.assertLess(time.monotonic() - t0, 8, t[:40])


@unittest.skipIf(SP is None, "scipy is not installed")
class AgainstScipy(unittest.TestCase):
    def test_distributions(self):
        rng = random.Random(4)
        for _ in range(60):
            df, d2 = rng.uniform(1, 80), rng.uniform(1, 80)
            t, x, p = rng.uniform(-6, 6), rng.uniform(0.01, 90), rng.uniform(0.001, 0.999)
            n, k, lam = rng.randint(1, 200), rng.randint(0, 200), rng.uniform(0.1, 60)
            k = min(k, n)
            for got, want in ((S.tcdf(t, df), SP.t.cdf(t, df)), (S.chi2cdf(x, df), SP.chi2.cdf(x, df)),
                              (S.fcdf(x / 9, df, d2), SP.f.cdf(x / 9, df, d2)), (S.norminv(p), SP.norm.ppf(p)),
                              (S.tinv(p, df), SP.t.ppf(p, df)), (S.chi2inv(p, df), SP.chi2.ppf(p, df)),
                              (S.binomcdf(n, k, p), SP.binom.cdf(k, n, p)), (S.poissoncdf(k, lam), SP.poisson.cdf(k, lam))):
                self.assertAlmostEqual(float(got), float(want), delta=1e-7 * max(1, abs(want)))

    def test_tests(self):
        rng = random.Random(5)
        for _ in range(15):
            a = [round(rng.gauss(10, 2), 3) for _ in range(rng.randint(5, 30))]
            b = [round(rng.gauss(11, 3), 3) for _ in range(rng.randint(5, 30))]
            want = SP.ttest_ind(a, b, equal_var=False)
            got = str(ask(f"ttest({a}, {b})"))
            nums = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?(?:e-?\d+)?", got.replace(str(a), "").replace(str(b), ""))]
            self.assertTrue(any(abs(n - want.statistic) < 0.01 for n in nums), (got, want))
            self.assertTrue(any(abs(n - want.pvalue) < 0.001 for n in nums), (got, want))


@unittest.skipIf(sympy is None, "sympy is not installed")
class AgainstSympy(unittest.TestCase):
    def test_expand_and_factor_give_an_equal_expression(self):
        x = sympy.symbols("x")
        for text in ("(x+1)^5", "(2x-3)*(x^2+x+1)", "x^2-5x+6", "x^3-x", "6x^2+7x+2", "x^4-16", "(x-1)*(x+1)*(x-2)"):
            want = sympy.sympify(re.sub(r"(\d)x", r"\1*x", text).replace("^", "**"), {"x": x})
            for op in ("expand", "factor"):
                got = ask(f"{op}({text})").splitlines()[0].rsplit(":", 1)[-1].rsplit("=", 1)[-1]
                got = got.split("  (")[0]       # a remark after the answer
                said = re.sub(r"\)\s*\(", ")*(", re.sub(r"(\d)\s*([x(])", r"\1*\2", got)).replace("^", "**").replace("·", "*")
                self.assertEqual(sympy.expand(sympy.sympify(said, {"x": x}) - want), 0, (op, text, got))


if __name__ == "__main__":
    unittest.main()
