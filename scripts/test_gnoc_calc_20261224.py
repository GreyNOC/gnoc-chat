"""Simple sums in chat (2026-12-24): "what is the square root of 40275" was read as a world question, got web tools
only, made 25 calls (12 of them osint on a placeholder domain) and ended on a <tool_call> written as text, with no
answer."""
import contextlib
import io
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_agent as G  # noqa: E402
import gnoc_calc as C  # noqa: E402
import gnoc_formulas as F  # noqa: E402
import gnoc_symbols as X  # noqa: E402
import test_gnoc_drive_20261120 as D  # noqa: E402

ASKED = "what is the square root of 40275"
WRITTEN = "<tool_call>\n<function=web_search>\n<parameter=query>\nsqrt 40275\n</parameter>\n</function>\n</tool_call>"


def names(tools):
    return {t["function"]["name"] for t in tools or []}


class Evaluate(unittest.TestCase):
    def test_values(self):
        for expr, want in (("sqrt(40275)", "200.686322404"), ("2x19846", "39692"), ("sqrt(144)", "12"),
                           ("0.1 + 0.2", "0.3"), ("15% of 80", "12"), ("20% off 50", "40"), ("2^10", "1024"),
                           ("5!", "120"), ("cbrt(-27)", "-3"), ("10 % 3", "1"), ("1,234.5 * 2", "2469"),
                           ("√16 + 1", "5"), ("round(2.567, 2)", "2.57"), ("2**-1", "0.5"), ("7 // 2", "3")):
            self.assertEqual(C.fmt(C.evaluate(expr)), want, expr)

    def test_an_inexact_value_says_so(self):
        self.assertIn("≈", C.line("1/3"))
        self.assertIn(" = ", C.line("3/8"))

    def test_nothing_but_arithmetic_runs(self):
        for bad in ("__import__('os').getcwd()", "(1).real", "open('x')", "{1: 2}", "'a'*9", "lambda: 1", "x", "", "5 5",
                    "1 if 1 else 2", "True + 1", "sqrt(-4)", "1/0", "min()"):
            self.assertRegex(C.t_calc(None, bad), r"^refused:", bad)

    def test_a_huge_result_is_refused_quickly(self):
        t0 = time.monotonic()
        for bad in ("9**9**9", "10**100000", "factorial(99999)", "1e999", "1" * 400, "-" * 250 + "1",
                    "(2**0.5)**99999", "round(1.5, 10**9)", "2**9999 * 2**9999 * 2**9999",
                    "x^99999 where x = 9 m", "(" * 400 + "1" + ")" * 400):
            self.assertRegex(C.t_calc(None, bad), r"^refused:", bad[:30])
        self.assertLess(time.monotonic() - t0, 2)


    def test_a_long_calculation_is_stopped(self):
        t0 = time.monotonic()
        self.assertIn("seconds", C.t_calc(None, "sum(sum(j, j, 1, k), k, 1, 9000)"))
        self.assertLess(time.monotonic() - t0, C.MAX_SECONDS + 2)
        self.assertEqual(C.line("1 + 1"), "1 + 1 = 2", "the next one has its own time")


class Maths(unittest.TestCase):
    def says(self, expr, want):
        self.assertIn(want, C.t_calc(None, expr), expr)

    def test_units(self):
        for expr, want in (
                ("5 kg * 9.81 m/s^2", "= 49.05 N"), ("10 m / 2 s", "= 5 m/s"), ("3 x 10^8 m/s * 2 s", "= 600000000 m"),
                ("12 V / 4 ohm", "= 3 A"), ("sqrt(16 m^2)", "= 4 m"), ("1/2*m*v^2 where m = 2 kg, v = 3 m/s", ": 9 J"),
                ("F = m*a where m = 2 kg and a = 3 m/s^2", ": 6 N"), ("2*pi*sqrt(L/g0) where L = 1 m", "2.00640929259 s"),
                ("sqrt(2*G*M_earth/R_earth) to km/s", "11.186"), ("h_planck*c/(500 nm) to eV", "2.479683"),
                ("n*R*T/V where n = 1 mol, T = 25 °C, V = 24.5 L", "101181.9"), ("sin(30 deg)", "≈ 0.5"),
                ("4.18 J/(g*K) * 100 g * 60 K", "= 25080 J")):
            self.says(expr, want)

    def test_conversions(self):
        for expr, want in (("100 km/h to mph", "62.1371192237 mph"), ("72 F to C", "22.2222222222 °C"),
                           ("-40 C to F", "= -40 °F"), ("5 ft 11 in to cm", "= 180.34 cm"), ("5 in to cm", "= 12.7 cm"),
                           ("how many feet are in a mile", "= 5280 feet"), ("1.5 kWh to J", "= 5400000 J"),
                           ("10 square feet to m^2", "0.9290304 m^2"), ("60 miles per hour to m/s", "= 26.8224 m/s")):
            self.says(expr, want)

    def test_units_that_do_not_match_are_refused(self):
        for bad in ("5 kg + 3 m", "2 kg to m", "ln(5 kg)", "2^(3 s)", "-300 C to K", "5 kg to lumber"):
            self.assertRegex(C.t_calc(None, bad), r"^refused:", bad)

    def test_equations(self):
        for expr, want in (
                ("solve x^2 - 5x + 6 = 0", "x = 2 or x = 3"), ("solve 2x + 3 = 11", "x = 4"),
                ("solve x^2 + 1 = 0", "x = -i or x = i"), ("solve (x-1)^4 = 0", ": x = 1"),
                ("solve x^3 - 6x^2 + 11x - 6 = 0", "x = 1 or x = 2 or x = 3"), ("solve 3(x+1) = 2x for x", "x = -3"),
                ("solve x + y = 5, x - y = 1", "x = 3, y = 2"), ("solve cos(x) = x", "x ≈ 0.739085133215"),
                ("solve v^2 = u^2 + 2*a*s for s where v = 20, u = 0, a = 10", "s = 20"),
                ("solve x = x + 1", "no solution"), ("solve x + y = 1, 2x + 2y = 2", "infinitely many"),
                ("solve x + y = 1, x + y = 2", "no solution"), ("solve 1/x = 0", "no real solution found")):
            self.says(expr, want)
        self.assertRegex(C.t_calc(None, "solve x + y = 3"), r"^refused:")
        self.assertRegex(C.t_calc(None, "solve x*y = 3, x + y = 4"), r"^refused:")

    def test_calculus(self):
        for expr, want in (("integral of x^2 from 0 to 3", "≈ 9"), ("integral of e^(-x^2) from -inf to inf", "1.77245385"),
                           ("integral of 1/sqrt(x) dx from 0 to 1", "≈ 2"), ("derivative of x^3 at x = 2", "≈ 12"),
                           ("second derivative of sin(x) at x = 1", "-0.84147098"), ("sum(k^2, k, 1, 100)", "= 338350")):
            self.says(expr, want)
        for bad in ("integral of 1/x from 0 to 1", "integral of 1/x^2 from -1 to 1", "derivative of abs(x) at 0",
                    "integral of e^(-x^2)"):
            self.assertRegex(C.t_calc(None, bad), r"^refused:", bad)

    def test_lists_and_whole_numbers(self):
        for expr, want in (("mean([2, 4, 4, 4, 5, 5, 7, 9])", "= 5"), ("pstdev(2, 4, 4, 4, 5, 5, 7, 9)", "= 2"),
                           ("median(3, 1, 2, 4)", "= 2.5"), ("det([[1,2],[3,4]])", "= -2"), ("norm([3,4])", "= 5"),
                           ("inv([[1,2],[3,4]])", "[[-2, 1], [1.5, -0.5]]"), ("cross([1,0,0],[0,1,0])", "[0, 0, 1]"),
                           ("comb(52,5)", "2598960"), ("factor(360)", "2^3 * 3^2 * 5"), ("isprime(97)", "yes"),
                           ("max(100,200)", "= 200")):
            self.says(expr, want)

    def test_an_angle_without_a_unit_is_said_to_be_radians(self):
        self.says("sin(30)", "radians")


class Formulas(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "agent", "formulas.json")
        p = mock.patch.object(F, "_path", lambda: self.path)
        p.start()
        self.addCleanup(p.stop)

    def says(self, expr, want):
        self.assertIn(want, C.t_calc(None, expr), expr)

    def test_derivatives_and_integrals_come_as_formulas(self):
        for expr, want in (
                ("derivative of x^3 + 2x", ": 3*x^2 + 2"), ("derivative of sin(x)*e^x", ": cos(x)*e^x + sin(x)*e^x"),
                ("derivative of a*t^2 with respect to t", ": 2*a*t"), ("second derivative of x^4", ": 12*x^2"),
                ("derivative of sqrt(1-x^2)", ": -x/sqrt(1 - x^2)"), ("integral of x^2", ": x^3/3 + C"),
                ("integral of x*sin(x)", ": sin(x) - x*cos(x) + C"), ("integral of 1/x", ": ln(abs(x)) + C"),
                ("integral of x*e^(-x^2) dx", ": -e^(-x^2)/2 + C"), ("integral of 1/(1+x^2)", ": atan(x) + C")):
            self.says(expr, want)

    def test_rearranging(self):
        for expr, want in (
                ("rearrange KE = 1/2*m*v^2 for v", "v = sqrt(2*KE/m) or v = -sqrt(2*KE/m)"),
                ("solve V = I*R for R", "R = V/I"), ("solve 1/f = 1/a + 1/b for a", "a = 1/(1/f - 1/b)"),
                ("make r the subject of V = 4/3*pi*r^3", "r = cbrt(3*V/(4*pi))"),
                ("solve a*x^2 + b*x + c = 0 for x", "x = (sqrt(b^2 - 4*a*c) - b)/(2*a)"),
                ("solve v^2 = u^2 + 2*a*s for s where v = 20 m/s, u = 0 m/s, a = 10 m/s^2", "s = 20 m"),
                ("solve F = G*m1*m2/r^2 for r where F = 1 N, m1 = 1000 kg, m2 = 1000 kg", "0.00816963891")):
            self.says(expr, want)
        self.assertRegex(C.t_calc(None, "solve x + cos(x) = y for x"), r"^refused:")

    def test_every_built_in_formula_holds(self):
        """Both sides have the same unit, each letter can be found from the rest, and its own name finds it."""
        by_number = {("compound interest", "n"), ("loan payment", "i")}
        for f in F.built_in():
            with self.subTest(f.name):
                f.check()
                self.assertIs(F._pick(f.name, [])[0], f)
                for n in f.letters:
                    if (f.name, n) not in by_number:
                        self.assertTrue(X.isolate(f.left, f.right, n)[0], n)

    def test_a_named_formula_is_worked_out(self):
        for expr, want in (
                ("formula kinetic energy", "KE = 1/2*m*v^2, where KE kinetic energy in J"),
                ("formula kinetic energy for v", "v = sqrt(2*KE/m)"),
                ("formula kinetic energy where m = 1200 kg, v = 27 m/s", "= 437400 J"),
                ("formula kinetic energy where KE = 9 J, m = 2 kg", "= 3 m/s"),
                ("formula kinetic energy for v in km/h where KE = 500 kJ, m = 1200 kg", "103.923048454 km/h"),
                ("formula kinetic energy where m = 1200, v = 27", "bare numbers were read as m in kg, v in m/s"),
                ("formula ohm's law where V = 12 V, R = 4 ohm", "I = V/R = 3 A"),
                ("formula snell law where n1 = 1, t1 = 30 deg, n2 = 1.5", "19.4712206345 deg"),
                ("formula carbon dating where N = 25, N0 = 100, T = 5730 year", "(11460 years)"),
                ("formula loan payment where P = 200000, M = 1073.64, n = 360", "0.00416664453"),
                ("formula dilution where C1 = 2 mol/L, C2 = 0.1 mol/L, V2 = 500 mL to mL", "= 25 mL"),
                ("formula elasticity potential energy where k = 200 N/m, x = 0.1 m", "= 1 J"),
                ("formula energy", "which one?")):
            self.says(expr, want)

    def test_a_numeric_search_is_well_inside_the_time_limit(self):
        t = time.process_time()
        self.says("formula loan payment where P = 200000, M = 1073.64, n = 360", "0.00416664453")
        self.assertLess(time.process_time() - t, 1.5)
        self.assertEqual(F._terms("elasticity"), F._terms("elast" + "ic"))

    def test_a_wrong_or_missing_value_is_said(self):
        for expr, want in (
                ("formula kinetic energy where m = 1200 N, v = 27 m/s", "m is the mass in kg"),
                ("formula kinetic energy where m = 2 kg", "still needs"), ("formula bananas", "no formula found"),
                ("formula snell law where n1 = 1, t1 = 30, n2 = 1.5", "write 30 deg"),
                ("formula ideal gas where n = 1 mol, T = 25 C, V = 24 L", "25 °C or 298 K")):
            self.says(expr, "refused:")
            self.says(expr, want)

    def test_the_labs_own_formula_is_kept(self):
        lift = ("formula save lift: L = 1/2*rho*v^2*S*CL, L lift N, rho density kg/m^3, v speed m/s, S wing area m^2, "
                "CL lift coefficient")
        self.says(lift, "saved lift")
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(os.stat(self.path).st_mode & 0o077, 0, "private to the user")
        self.says("formula lift where L = 5000 N, rho = 1.225 kg/m^3, S = 16 m^2, CL = 1.2 to km/h", "74.2307")
        self.says("formula list", "1 saved: lift")
        self.says(lift, "it replaced")
        self.says("formula forget lift", "forgot lift")
        self.says("formula list", "None saved yet")

    def test_a_bad_formula_is_not_saved(self):
        for text in ("bad: P = V*I*t, P power W, V voltage V, I current A, t time s", "short: P = V*I, P power W",
                     "ohm law: P = V*I, P power W, V voltage V, I current A", "x: y = <b>, y b", "half: P = , P power W"):
            self.assertRegex(C.t_calc(None, "formula save " + text), r"^refused:", text)
        self.assertFalse(os.path.exists(self.path))

    def test_a_damaged_file_is_said_and_not_overwritten(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w") as f:
            f.write("{not json")
        self.says("formula save watt: P = V*I, P power W, V voltage V, I current A", "could not be read")
        with open(self.path) as f:
            self.assertEqual(f.read(), "{not json")


class SumInAMessage(unittest.TestCase):
    def test_sums(self):
        for text, want in ((ASKED, "200.686322404"), ("what is 2x19846", "39692"), ("2+2", "4"), ("2 + 2 = ?", "4"),
                           ("What's 15% of 80?", "12"), ("cube root of 27", "3"), ("whats 12 squared", "144"),
                           ("how much is 3 plus 4 times 2", "11"), ("what is 10 divided by 4?", "2.5"),
                           ("what is 7 - 3", "4"), ("what is 5!", "120"), ("what is 100/7?", "14.2857142857")):
            self.assertTrue((C.answer_for(text) or "").endswith(" " + want), f"{text!r}: {C.answer_for(text)!r}")

    def test_more_than_a_sum(self):
        for text, want in (("what is 100 km/h in mph", "62.1371192237 mph"), ("convert 72 F to C", "22.2222222222 °C"),
                           ("how many feet in a mile?", "5280 feet"), ("solve x^2 - 5x + 6 = 0", "x = 2 or x = 3"),
                           ("what is the integral of x^2 from 0 to 3", "9"), ("derivative of x^3 at x = 2", "12"),
                           ("what is the derivative of x^2", ": 2*x"), ("rearrange V = I*R for R", ": R = V/I")):
            self.assertTrue((C.answer_for(text) or "").endswith(want), f"{text!r}: {C.answer_for(text)!r}")

    def test_anything_else_is_the_models(self):
        for text in ("hello", "what is 40275", "what is 24/7", "what is 9/11", "what is 2026-12-24", "call 555-1234",
                     "what is 10.1.1.1", "is 7 prime", "what is 2x4 lumber", "who won the 1998 world cup?",
                     "fix the add bug in calc.py", "convert 5 pdf to docx",
                     "how many people live in peru", "solve the puzzle where a = b", "how many days in a year",
                     "solve x^2-5x+6=0 and explain the steps", "1 day to go", "what is 1/0", "", None, "find 3 files"):
            self.assertIsNone(C.answer_for(text), text)


class Tools(unittest.TestCase):
    def test_a_world_question_can_calculate(self):
        self.assertIn("calc", names(G.turn_tools(False, False, world=True, text="how much is a 15% tip on 82.50")))
        self.assertIn("calc", names(G.turn_tools(False, False, general=True)))
        self.assertIn("calc", names(G.turn_tools(False, False, code=True)))

    def test_osint_needs_a_domain_to_look_up(self):
        for q in (ASKED, "why is the sky blue?"):
            self.assertNotIn("osint", names(G.turn_tools(False, False, world=True, text=q)), q)
        for q in ("how old is acme.com", "who registered that domain?"):
            self.assertIn("osint", names(G.turn_tools(False, False, world=True, text=q)), q)


class SumsInAnAnswer(unittest.TestCase):
    def test_wrong_ones_are_found(self):
        for text, true in (("F = 0.5 * 1.225 * (120/3.6)^2 * 0.3 * 2.2 = 1463.2 N", "449.166666667"),
                           ("v = sqrt(2*L/(rho*S*CL)) = sqrt(2*5000/(1.225*16*1.2)) = 20.1 m/s", "20.6196524711"),
                           ("So 17 * 23 = 401.", "391"), ("The total is 12.50 + 3.75 = $17.25", "16.25"),
                           ("**12 × 12 = 142**", "144"), ("2^10 = 1000", "1024")):
            got = C.wrong_sums(text)
            self.assertEqual(len(got), 1, text)
            self.assertIn(true, got[0][1])

    def test_right_rounded_converted_or_other_ones_are_left_alone(self):
        for text in ("17 × 23 = 391", "5 GB / 100 Mbps = 400 s = 6.67 min", "5000/60 = 83.3 min", "1/3 = 33.3%",
                     "1e-3 * ln(5) = 1.609 ms", "120/3.6 = 33.3 m/s", "x = 5", "a == b", "1/3 = 0.33", "22/7 ≈ 3.14",
                     "10 / 4 = 2 remainder 2", "7 / 2 = 3 (integer division)", "17 = 3 * 5 + 2", "1 + 1 = 10 in binary",
                     "3 * 400 = 1,200", "2 * 10^3 = 2000", "```\nx = 1 + 1 = 3\n```", "2x + 3 = 11", "50 / 200 = 25%",
                     "40 * 9/5 + 32 = 104 °F", "version 3.1 = 4", "12/24 = Christmas Eve", "", None):
            self.assertEqual(C.wrong_sums(text), [], text)

    def test_a_problem_with_quantities(self):
        for text in (Turn.CAR, "how long does it take a 5 GB file to download at 100 Mbps"):
            self.assertTrue(C.gives_quantities(text), text)
        for text in ("set the timeout to 30 s and the limit to 5 MB", "how do i merge 2 branches in 3 steps",
                     "what happened in 1998 and 2002 in france", "what does error 404 and 500 mean", ""):
            self.assertFalse(C.gives_quantities(text), text)

    def test_the_result_is_given_in_his_own_unit_too(self):
        for expr, want in (("0.5 mol/L * 2 L / 0.1 mol/L", "0.01 m^3 = 10 L"), ("5 km + 300 m", "5300 m = 5.3 km"),
                           ("5 kg * 9.81 m/s^2", "= 49.05 N"), ("100 km/h to mph", "62.1371192237 mph")):
            self.assertTrue(C.t_calc(None, expr).endswith(want), C.t_calc(None, expr))

    def test_bytes_are_not_turned_into_bits_twice(self):
        self.assertRegex(C.t_calc(None, "5 GB * 8 / 100 Mbps"), r"^refused: B is bytes")
        self.assertIn("400 s", C.t_calc(None, "5 GB / 100 Mbps"))
        self.assertIn("320000000000 bit", C.t_calc(None, "5 GB * 8"))


class Turn(D.Root):
    def run_turn(self, words, replies):
        self.offered, self.sent, left = [], [], list(replies)

        def llm(model, host, msgs, tools=None, *a, **k):
            self.offered.append(names(tools))
            self.sent.append([str(m.get("content") or "") for m in msgs])
            return dict(left.pop(0)) if len(left) > 1 else dict(left[0])
        old = G.llm_chat
        G.llm_chat = llm
        self.addCleanup(setattr, G, "llm_chat", old)
        agent = G.Agent(interactive=False)
        agent.s.update({"self_review": False, "learn": False, "_typed": words})
        return agent.turn(words) or ""

    CAR = "what is the drag force on a car at 120 km/h with Cd 0.3, frontal area 2.2 m^2 and air density 1.225 kg/m^3?"

    def says(self, text):
        return {"role": "assistant", "content": text}

    def calls(self, expr):
        return {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "calc", "arguments": {"expression": expr}}}]}

    def test_a_wrong_sum_is_sent_back_and_then_marked(self):
        """2026-12-24, his own model: 0.5 * 1.225 * (120/3.6)^2 * 0.3 * 2.2 was given as 1463.2 N."""
        wrong = "F = 0.5 * 1.225 * (120/3.6)^2 * 0.3 * 2.2 = 1463.2 N"
        ans = self.run_turn("explain drag to me", [self.says(wrong), self.says("It is 449 N.")])
        self.assertEqual(ans, "It is 449 N.")
        self.assertIn("449.166666667", self.sent[1][-1])
        ans = self.run_turn("explain drag to me", [self.says(wrong)])
        self.assertIn("(gnoc: worked out exactly:", ans)
        self.assertLessEqual(len(self.offered), 3)

    def test_a_problem_with_quantities_is_worked_out_with_calc(self):
        ans = self.run_turn(self.CAR, [self.says("About 1463 N."), self.calls(
            "formula drag force where v = 120 km/h, Cd = 0.3, A = 2.2 m^2, rho = 1.225 kg/m^3"), self.says("449 N.")])
        self.assertEqual(ans, "449 N.")
        self.assertIn("THIS MESSAGE GIVES QUANTITIES", self.sent[0][-1])     # with the message: the head stays the same
        self.assertNotIn("GIVES QUANTITIES", self.sent[0][0])
        self.assertIn("449.166666667", self.sent[2][-1])
        self.run_turn("why is the sky blue?", [self.says("Rayleigh scattering.")])
        self.assertNotIn("GIVES QUANTITIES", self.sent[0][-1])
        self.assertEqual(len(self.sent), 1)

    def test_a_formula_is_not_said_to_be_saved_when_it_is_not(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(F, "_path", lambda: os.path.join(d, "f.json")):
            ask = "save this formula for our lab: P = V*I"
            ans = self.run_turn(ask, [self.says("Formula saved as watt.")])
            self.assertIn("no formula was saved", ans)
            ans = self.run_turn(ask, [self.says("Formula saved as watt."), self.calls(
                "formula save watt: P = V*I, P power W, V voltage V, I current A"), self.says("The formula is saved.")])
            self.assertEqual(ans, "The formula is saved.")
            self.assertTrue(os.path.exists(os.path.join(d, "f.json")))

    def test_the_number_is_given_to_the_model(self):
        ans = self.run_turn(ASKED, [{"role": "assistant", "content": "It is about 200.686."}])
        self.assertEqual(ans, "It is about 200.686.")
        self.assertIn("200.686322404", self.sent[0][-1])
        self.assertEqual(self.offered, [set()])

    def test_a_model_that_only_calls_tools_still_gets_him_the_answer(self):
        call = {"function": {"name": "web_search", "arguments": {"query": "sqrt 40275"}}}
        for reply in ({"role": "assistant", "content": WRITTEN}, {"role": "assistant", "content": ""},
                      {"role": "assistant", "content": "", "tool_calls": [call]}):
            ans = self.run_turn(ASKED, [reply])
            self.assertIn("200.686322404", ans)
            self.assertNotIn("<tool_call>", ans)
            self.assertEqual(len(self.offered), 1, "one model call, not twenty-five")

    def test_the_written_call_is_never_on_screen(self):
        for content, want in ((WRITTEN, "200.686322404"), ("It is 200.69.", "It is 200.69.")):
            def llm(model, host, msgs, tools=None, on_text=None, *a, text=content, **k):
                for i in range(0, len(text), 7):
                    on_text and on_text(text[i:i + 7])
                return {"role": "assistant", "content": text}
            out = io.StringIO()
            with mock.patch.object(G, "llm_chat", llm), contextlib.redirect_stdout(out):
                agent = G.Agent(interactive=False)
                agent.s.update({"self_review": False, "learn": False, "_typed": ASKED})
                agent.turn(ASKED)
            self.assertNotIn("tool_call", out.getvalue())
            self.assertEqual(out.getvalue().count(want), 1, out.getvalue())

    def test_with_every_tool_off_it_is_asked_for_words(self):
        """The turn as it was reported: the tools are off and all that comes back is a call written as text."""
        words = "who won the 1998 world cup?"
        G.TOOLS["web_search"], keep = (lambda ctx, **k: "refused: no", *G.TOOLS["web_search"][1:]), G.TOOLS["web_search"]
        self.addCleanup(G.TOOLS.__setitem__, "web_search", keep)
        calls = [{"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "web_search", "arguments": {"query": f"cup {w}"}}}]}
            for w in ("a", "bb", "ccc", "dddd", "eeeee", "ffffff", "ggggggg", "hhhhhhhh")]
        ans = self.run_turn(words, calls + [{"role": "assistant", "content": WRITTEN},
                                            {"role": "assistant", "content": "France won it."}])
        self.assertEqual(ans, "France won it.")
        self.assertEqual(self.offered[-1], set(), "no tools on the last ask")

    def test_it_is_asked_for_words_only_once(self):
        ans = self.run_turn("thanks, bye", [{"role": "assistant", "content": WRITTEN}])
        self.assertIn("did NOT run", ans)
        self.assertEqual(len(self.offered), 2)


if __name__ == "__main__":
    unittest.main()
