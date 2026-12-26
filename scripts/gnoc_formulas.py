"""gnoc_formulas.py - named formulas for gnoc_calc, with what each letter means and the unit it is in.

    formula kinetic energy                                     KE = 1/2*m*v^2, and what the letters are
    formula kinetic energy for v                               v = sqrt(2*KE/m)
    formula kinetic energy where m = 1200 kg, v = 27 m/s       the missing letter, worked out
    formula save lift coefficient: CL = 2*L/(rho*v^2*A), CL lift coefficient, L lift N, rho density kg/m^3, ...

A small model picks a formula far better than it recalls one, so the choice, the rearranging and the units are done
here: a value whose unit is not the letter's unit is refused, and so is a saved formula whose two sides have different
units. The lab's own formulas are kept in one JSON file in gnoc's state folder.
"""
import ast
import json
import os
import re
from fractions import Fraction

import gnoc_symbols as X
import gnoc_units as U

MAX_SAVED = 500

# name; other words for it | equation | letters: symbol meaning [unit]; a "=" gives the value used when none is given
_BUILT_IN = """
speed; velocity distance time average | v = d/t | v speed m/s, d distance m, t time s
acceleration; change of speed | a = (v - u)/t | a acceleration m/s^2, v final speed m/s, u initial speed m/s, t time s
final speed under constant acceleration; suvat v=u+at | v = u + a*t | v final speed m/s, u initial speed m/s, a acceleration m/s^2, t time s
distance under constant acceleration; suvat displacement braking | s = u*t + 1/2*a*t^2 | s distance m, u initial speed m/s, a acceleration m/s^2, t time s
speed after a distance; suvat stopping braking distance | v^2 = u^2 + 2*a*s | v final speed m/s, u initial speed m/s, a acceleration m/s^2, s distance m
free fall speed; drop impact hits ground | v = sqrt(2*g*h) | v impact speed m/s, h height m, g gravity m/s^2 = g0
free fall time; drop falling | t = sqrt(2*h/g) | t fall time s, h height m, g gravity m/s^2 = g0
projectile range; throw launch cannon | R = v^2*sin(2*theta)/g | R range m, v launch speed m/s, theta launch angle, g gravity m/s^2 = g0
projectile maximum height; throw launch peak | H = v^2*sin(theta)^2/(2*g) | H maximum height m, v launch speed m/s, theta launch angle, g gravity m/s^2 = g0
force; newton second law mass acceleration | F = m*a | F force N, m mass kg, a acceleration m/s^2
weight; gravity force | W = m*g | W weight N, m mass kg, g gravity m/s^2 = g0
friction; coefficient normal force | F = mu*N | F friction force N, mu coefficient of friction, N normal force N
momentum | p = m*v | p momentum kg*m/s, m mass kg, v speed m/s
impulse; force time change of momentum | J = F*t | J impulse N*s, F force N, t time s
kinetic energy; energy of motion | KE = 1/2*m*v^2 | KE kinetic energy J, m mass kg, v speed m/s
gravitational potential energy; height lift | PE = m*g*h | PE potential energy J, m mass kg, h height m, g gravity m/s^2 = g0
work; force distance energy | W = F*d*cos(theta) | W work J, F force N, d distance m, theta angle between them = 0
power from work; energy time rate | P = W/t | P power W, W work or energy J, t time s
power from force and speed; engine | P = F*v | P power W, F force N, v speed m/s
efficiency; useful output input | eta = Pout/Pin | eta efficiency, Pout useful power W, Pin input power W
spring force; hooke law | F = k*x | F force N, k spring constant N/m, x extension m
spring energy; elasticity potential | E = 1/2*k*x^2 | E energy J, k spring constant N/m, x extension m
torque; moment lever | tau = F*r | tau torque N*m, F force N, r lever arm m
centripetal force; circular motion | F = m*v^2/r | F centripetal force N, m mass kg, v speed m/s, r radius m
centripetal acceleration; circular motion | a = v^2/r | a centripetal acceleration m/s^2, v speed m/s, r radius m
angular speed; angular velocity rpm frequency | w = 2*pi*f | w angular speed 1/s, f frequency Hz
rotational kinetic energy; flywheel | E = 1/2*I*w^2 | E energy J, I moment of inertia kg*m^2, w angular speed 1/s
pendulum period; swing | T = 2*pi*sqrt(L/g) | T period s, L length m, g gravity m/s^2 = g0
mass spring period; oscillator | T = 2*pi*sqrt(m/k) | T period s, m mass kg, k spring constant N/m
density; mass volume | rho = m/V | rho density kg/m^3, m mass kg, V volume m^3
stress; tensile strength | sigma = F/A | sigma stress Pa, F force N, A cross-section m^2
young modulus; stiffness strain elasticity | Y = F*L/(A*dL) | Y young modulus Pa, F force N, L length m, A cross-section m^2, dL extension m
pressure; force area | P = F/A | P pressure Pa, F force N, A area m^2
fluid pressure at depth; hydrostatic water column | P = rho*g*h | P pressure Pa, rho density kg/m^3, h depth m, g gravity m/s^2 = g0
buoyancy; archimedes upthrust | F = rho*V*g | F buoyant force N, rho fluid density kg/m^3, V volume displaced m^3, g gravity m/s^2 = g0
flow rate; pipe continuity | Q = A*v | Q flow rate m^3/s, A cross-section m^2, v flow speed m/s
drag force; air resistance | F = 1/2*rho*v^2*Cd*A | F drag force N, rho density kg/m^3, v speed m/s, Cd drag coefficient, A frontal area m^2
terminal velocity; falling drag parachute | v = sqrt(2*m*g/(rho*Cd*A)) | v terminal speed m/s, m mass kg, rho density kg/m^3, Cd drag coefficient, A frontal area m^2, g gravity m/s^2 = g0
reynolds number; laminar turbulent | Re = rho*v*L/mu | Re reynolds number, rho density kg/m^3, v speed m/s, L length m, mu viscosity Pa*s
gravitational force; newton gravity two masses | F = G*m1*m2/r^2 | F force N, m1 first mass kg, m2 second mass kg, r distance m, G gravitational constant m^3/(kg*s^2) = G
surface gravity; planet | g = G*M/r^2 | g surface gravity m/s^2, M mass kg, r radius m, G gravitational constant m^3/(kg*s^2) = G
escape velocity; planet rocket | v = sqrt(2*G*M/r) | v escape speed m/s, M mass kg, r radius m, G gravitational constant m^3/(kg*s^2) = G
orbital speed; satellite circular orbit | v = sqrt(G*M/r) | v orbital speed m/s, M central mass kg, r orbit radius m, G gravitational constant m^3/(kg*s^2) = G
orbital period; kepler third law satellite | T = 2*pi*sqrt(a^3/(G*M)) | T period s, a semi-major axis m, M central mass kg, G gravitational constant m^3/(kg*s^2) = G
schwarzschild radius; black hole event horizon | r = 2*G*M/c^2 | r radius m, M mass kg, G gravitational constant m^3/(kg*s^2) = G, c speed of light m/s = c
rocket equation; tsiolkovsky delta-v | dv = ve*ln(m0/mf) | dv change of speed m/s, ve exhaust speed m/s, m0 full mass kg, mf empty mass kg
wave speed; frequency wavelength | v = f*L | v wave speed m/s, f frequency Hz, L wavelength m
wavelength of light; radio wifi antenna frequency | L = c/f | L wavelength m, f frequency Hz, c speed of light m/s = c
snell law; refraction index | n1*sin(t1) = n2*sin(t2) | n1 first index, t1 first angle, n2 second index, t2 second angle
thin lens; focal length image object mirror | 1/f = 1/do + 1/di | f focal length m, do object distance m, di image distance m
diffraction grating; slit maxima | d*sin(theta) = n*L | d slit spacing m, theta angle, n order, L wavelength m
sound level; decibel intensity | dB = 10*log(I/I0) | dB level in decibels, I intensity W/m^2, I0 reference intensity W/m^2 = 1e-12 W/m^2
decibel power ratio; gain loss | dB = 10*log(P2/P1) | dB gain in decibels, P2 output power W, P1 input power W
inverse square law; intensity distance | I = P/(4*pi*r^2) | I intensity W/m^2, P source power W, r distance m
ohm law; voltage current resistance | V = I*R | V voltage V, I current A, R resistance ohm
electrical power; volts amps watts | P = V*I | P power W, V voltage V, I current A
power in a resistor; joule heating current | P = I^2*R | P power W, I current A, R resistance ohm
electrical energy; kwh appliance | E = P*t | E energy J, P power W, t time s
resistors in parallel; two resistors | 1/R = 1/R1 + 1/R2 | R combined resistance ohm, R1 first resistor ohm, R2 second resistor ohm
resistors in series; two resistors | R = R1 + R2 | R combined resistance ohm, R1 first resistor ohm, R2 second resistor ohm
voltage divider; two resistors output | Vout = Vin*R2/(R1 + R2) | Vout output voltage V, Vin input voltage V, R1 top resistor ohm, R2 bottom resistor ohm
resistance of a wire; resistivity | R = rho*L/A | R resistance ohm, rho resistivity ohm*m, L length m, A cross-section m^2
charge; current time | Q = I*t | Q charge C, I current A, t time s
coulomb law; electric force charges | F = k*q1*q2/r^2 | F force N, q1 first charge C, q2 second charge C, r distance m, k coulomb constant N*m^2/C^2 = k_e
electric field of a charge; point | E = k*q/r^2 | E field N/C, q charge C, r distance m, k coulomb constant N*m^2/C^2 = k_e
capacitance; charge voltage | C = Q/V | C capacitance F, Q charge C, V voltage V
capacitor energy; stored | E = 1/2*C*V^2 | E energy J, C capacitance F, V voltage V
rc time constant; filter charging | tau = R*C | tau time constant s, R resistance ohm, C capacitance F
capacitor discharge; rc decay | V = V0*e^(-t/(R*C)) | V voltage V, V0 initial voltage V, t time s, R resistance ohm, C capacitance F
rc filter cutoff; low pass high pass frequency | f = 1/(2*pi*R*C) | f cutoff frequency Hz, R resistance ohm, C capacitance F
lc resonance; resonant frequency tuned circuit | f = 1/(2*pi*sqrt(L*C)) | f frequency Hz, L inductance H, C capacitance F
magnetic force on a charge; lorentz | F = q*v*B*sin(theta) | F force N, q charge C, v speed m/s, B magnetic field T, theta angle to the field = 90 deg
magnetic force on a wire; motor | F = B*I*L | F force N, B magnetic field T, I current A, L length m
magnetic field of a wire; straight current | B = mu*I/(2*pi*r) | B magnetic field T, I current A, r distance m, mu permeability N/A^2 = mu0
transformer; turns ratio | V1/V2 = N1/N2 | V1 primary voltage V, V2 secondary voltage V, N1 primary turns, N2 secondary turns
heat; specific heat capacity warm water | Q = m*c*dT | Q heat J, m mass kg, c specific heat J/(kg*K), dT temperature change K
latent heat; melt boil evaporate | Q = m*L | Q heat J, m mass kg, L latent heat J/kg
heat conduction; insulation wall | P = k*A*dT/d | P heat flow W, k thermal conductivity W/(m*K), A area m^2, dT temperature difference K, d thickness m
thermal expansion; length | dL = alpha*L*dT | dL change of length m, alpha expansion coefficient 1/K, L length m, dT temperature change K
ideal gas law; pressure volume temperature moles | P*V = n*R*T | P pressure Pa, V volume m^3, n amount mol, T temperature K, R gas constant J/(mol*K) = R
combined gas law; boyle charles | P1*V1/T1 = P2*V2/T2 | P1 first pressure Pa, V1 first volume m^3, T1 first temperature K, P2 second pressure Pa, V2 second volume m^3, T2 second temperature K
radiated power; stefan boltzmann black body | P = eps*sigma*A*T^4 | P power W, eps emissivity = 1, A area m^2, T temperature K, sigma stefan-boltzmann constant W/(m^2*K^4) = sigma_sb
wien law; peak wavelength black body | L = b/T | L peak wavelength m, T temperature K, b wien constant m*K = 2.897771955e-3 m*K
carnot efficiency; heat engine maximum | eta = 1 - Tc/Th | eta efficiency, Tc cold temperature K, Th hot temperature K
mass energy equivalence; einstein e=mc2 | E = m*c^2 | E energy J, m mass kg, c speed of light m/s = c
photon energy; planck light frequency | E = h*f | E energy J, f frequency Hz, h planck constant J*s = h_planck
photon energy from wavelength; planck light colour | E = h*c/L | E energy J, L wavelength m, h planck constant J*s = h_planck, c speed of light m/s = c
de broglie wavelength; matter wave | L = h/(m*v) | L wavelength m, m mass kg, v speed m/s, h planck constant J*s = h_planck
photoelectric effect; work function electron | KE = h*f - phi | KE electron energy J, f frequency Hz, phi work function J, h planck constant J*s = h_planck
lorentz factor; relativity time dilation | gamma = 1/sqrt(1 - v^2/c^2) | gamma lorentz factor, v speed m/s, c speed of light m/s = c
radioactive decay; amount remaining | N = N0*e^(-k*t) | N amount left, N0 initial amount, k decay constant 1/s, t time s
half-life; decay constant | T = ln(2)/k | T half-life s, k decay constant 1/s
amount left after half-lives; radioactive carbon dating caffeine | N = N0*2^(-t/T) | N amount left, N0 initial amount, t time s, T half-life s
moles; molar mass amount | n = m/M | n amount mol, m mass kg, M molar mass kg/mol
molarity; concentration solution | C = n/V | C concentration mol/m^3, n amount mol, V volume m^3
dilution; stock solution lab | C1*V1 = C2*V2 | C1 stock concentration mol/m^3, V1 stock volume m^3, C2 final concentration mol/m^3, V2 final volume m^3
ph; acidity hydrogen | pH = -log(H) | pH acidity, H hydrogen ion concentration in mol/L as a plain number
beer lambert law; absorbance spectrophotometer | A = eps*l*C | A absorbance, eps molar absorptivity m^2/mol, l path length m, C concentration mol/m^3
circle area | A = pi*r^2 | A area m^2, r radius m
circle circumference; perimeter | C = 2*pi*r | C circumference m, r radius m
sphere volume; ball | V = 4/3*pi*r^3 | V volume m^3, r radius m
sphere surface area; ball | A = 4*pi*r^2 | A area m^2, r radius m
cylinder volume; tank pipe | V = pi*r^2*h | V volume m^3, r radius m, h height m
cone volume | V = 1/3*pi*r^2*h | V volume m^3, r radius m, h height m
triangle area | A = 1/2*b*h | A area m^2, b base m, h height m
pythagoras; right triangle hypotenuse | c^2 = a^2 + b^2 | c hypotenuse m, a first side m, b second side m
compound interest; savings investment growth | A = P*(1 + r/n)^(n*t) | A final amount, P principal, r yearly rate, n compoundings in each year of the term = 1, t term in whole years or parts
loan payment; mortgage monthly | M = P*i/(1 - (1 + i)^(-n)) | M payment each period, P amount borrowed, i rate per period, n number of payments
exponential growth; doubling population | N = N0*e^(r*t) | N final amount, N0 initial amount, r growth rate 1/s, t time s
shannon capacity; channel bandwidth noise | C = B*log2(1 + S/N) | C capacity 1/s, B bandwidth Hz, S signal power W, N noise power W
password entropy; brute force bits keyspace | H = L*log2(N) | H bits of entropy, L length in characters, N size of the character set
brute force time; cracking guesses keyspace | t = N^L/(2*r) | t average time s, N size of the character set, L length in characters, r guesses per second 1/s
transfer time; download bandwidth file size | t = S/B | t time s, S size bit, B bandwidth bit/s
z score; standard score | z = (x - mu)/sigma | z z score, x value, mu mean, sigma standard deviation
standard error; sample mean | SE = sigma/sqrt(n) | SE standard error, sigma standard deviation, n sample size
bayes theorem; posterior probability test | P = s*p/(s*p + f*(1 - p)) | P probability given a positive, s sensitivity, p base rate, f false positive rate
"""


def _calc():
    import gnoc_calc
    return gnoc_calc


def _no(why):
    return _calc().CalcError(why)


def _one(unit):
    """One of a unit: 1 kg, 1/s."""
    return _calc()._Run.value(unit if unit.startswith("1/") else "1 " + unit, {})


def _unit_like(word):
    names = re.findall(r"[^\W\d]+", word)
    return bool(names) and all(U.unit(n) for n in names) or re.match(r"1/[^\W\d]", word)


def _letters(text):
    """{symbol: (meaning, unit text, default text)} from 'm mass kg, g gravity m/s^2 = g0'."""
    out = {}
    for part in text.split(","):
        part, _, default = part.partition("=")
        words = part.split()
        if not words:
            continue
        if not re.fullmatch(r"[^\W\d]\w*", words[0]) or words[0] in ("e", "pi"):
            raise _no(f"a letter must be a name (and not e or pi, which are numbers), not {words[0][:20]!r}")
        unit = words.pop() if len(words) > 1 and _unit_like(words[-1]) and (
            len(words) > 2 or not words[-1].isalpha() or len(words[-1]) < 4) else ""
        out[words[0]] = (" ".join(words[1:]) or words[0], unit, default.strip())
    return out


class Formula:
    def __init__(self, name, also, equation, letters, own=False):
        self.name, self.also, self.equation, self.letters, self.own = name, also, equation, letters, own
        left, _, right = equation.partition("=")
        if not left.strip() or not right.strip() or "=" in right:
            raise _no("write the formula as one equation, like P = V*I")
        self.left, self.right = X.read(left), X.read(right)
        used = X.names(self.left) | X.names(self.right)
        if used - set(letters):
            raise _no("say what these letters are, with their units: " + ", ".join(sorted(used - set(letters))))
        for extra in set(letters) - used:
            raise _no(f"{extra} is described but not in the formula")

    def dims(self, letter):
        unit = self.letters[letter][1]
        return U.split(_one(unit))[1] if unit else U.NONE

    def check(self):
        """Both sides must have the same unit: tried with a value of the right unit for every letter."""
        letters, why = sorted(self.letters), None
        for order in (letters, letters[::-1], letters[1::2] + letters[::2], letters[::2] + letters[1::2]):
            env = {n: U.make(0.31 + 0.17 * i, self.dims(n)) for i, n in enumerate(order)}
            try:
                a, b = X.value(self.left, env), X.value(self.right, env)
                break
            except U.UnitError as e:
                raise _no(str(e)) from None
            except (ArithmeticError, ValueError) as e:      # a root of a negative number: other values may do
                why = e
        else:
            raise _no(f"it could not be worked out for any trial values ({why})")
        if U.split(a)[1] != U.split(b)[1]:
            raise _no(f"the two sides have different units: {U.name(U.split(a)[1])} and {U.name(U.split(b)[1])}")

    def text(self):
        said = []
        for n, (what, unit, default) in self.letters.items():
            said.append(f"{n} {what}" + (f" in {unit}" if unit else "") + (f" ({default} unless given)" if default else ""))
        return f"{self.name}: {self.equation}, where " + ", ".join(said)


def _table(text):
    out = []
    for line in text.strip().splitlines():
        names, eq, letters = (p.strip() for p in line.split("|"))
        name, _, also = names.partition(";")
        out.append(Formula(name.strip(), also.strip(), eq, _letters(letters)))
    return out


_cache = {}


def built_in():
    if "built" not in _cache:
        _cache["built"] = _table(_BUILT_IN)
    return _cache["built"]


# ---------------------------------------------------------------- the lab's own
def _path():
    from gnoc_core.state import STATE
    return os.path.join(STATE.agent_dir, "formulas.json")


def _rows():
    try:
        with open(_path(), encoding="utf-8") as f:
            rows = json.load(f)
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        raise _no(f"the saved formulas could not be read ({_path()}: {type(e).__name__})") from None


def own():
    out = []
    for r in _rows():
        try:
            out.append(Formula(str(r["name"]), "", str(r["equation"]), _letters(str(r["letters"])), own=True))
        except (KeyError, ValueError):
            continue        # one bad row must not take the others with it
    return out


def _write(rows):
    from gnoc_core.util import _atomic_json
    os.makedirs(os.path.dirname(_path()), exist_ok=True)
    _atomic_json(_path(), rows)


def save(text):
    name, _, rest = text.partition(":")
    name = " ".join(name.split()).lower()
    if len(rest) > 600 or not re.fullmatch(r"[\w\s.,;=+*/^()'%-]*", rest):
        raise _no("a formula is up to 600 characters of letters, numbers and + - * / ^ ( )")
    if not rest.strip() or not re.fullmatch(r"[a-z0-9][\w '\-]{1,59}", name):
        raise _no("write it as: formula save <name>: P = V*I, P power W, V voltage V, I current A")
    eq, *letters = _calc().M._split(rest, ",;")
    f = Formula(name, "", eq, _letters(", ".join(letters)), own=True)
    f.check()
    if any(b.name == name for b in built_in()):
        raise _no(f"{name!r} is already a built-in formula: choose another name")
    rows = _rows()
    old = [r for r in rows if r.get("name") == name]
    rows = [r for r in rows if r.get("name") != name]
    if len(rows) >= MAX_SAVED:
        raise _no(f"{MAX_SAVED} formulas are saved already: forget one first")
    rows.append({"name": name, "equation": f.equation, "letters": ", ".join(letters)})
    _write(rows)
    return "saved " + f.text() + (f" (it replaced {old[0].get('equation')})" if old else "") + ". Its units check"


def forget(name):
    name = " ".join(name.split()).lower()
    rows = _rows()
    old = [r for r in rows if r.get("name") == name]
    if not old:
        raise _no(f"no saved formula is called {name[:60]!r}")
    _write([r for r in rows if r.get("name") != name])
    return f"forgot {name}: {old[0].get('equation')}"


# ---------------------------------------------------------------- finding one
_SMALL = set("the a an of for in to and or on is at by with from what formula equation law".split())


def _stem(w):
    return w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w


def _terms(text):
    return [_stem(re.sub(r"icity$", "ic", w)) for w in re.findall(r"[a-z0-9]+", text.lower().replace("'s", "")) if w not in _SMALL]


def find(words, letters=()):
    """Formulas for some words, best first; letters are names that must be in it."""
    want = _terms(words)
    if not want:
        return []
    out = []
    for f in own() + built_in():
        if set(letters) - set(f.letters):
            continue
        name, also = _terms(f.name), _terms(f.also)
        means = {t for what, _, _ in f.letters.values() for t in _terms(what)}
        hit = [3 if t in name else 2 if t in also else 1 if t in means else 0 for t in want]
        if not any(hit):
            continue
        score = sum(hit) - 1.5 * hit.count(0) - 0.4 * len(set(name) - set(want)) + (4 if name == want else 0) + f.own
        out.append((score, f))
    out.sort(key=lambda p: -p[0])
    return [(s, f) for s, f in out if s > 0]


def _pick(words, letters):
    got = find(words, letters)
    if not got:
        got = find(words)
        if got and letters:
            raise _no(f"no formula for {words[:60]!r} has the letters {', '.join(letters)}. Closest: {got[0][1].text()}")
        raise _no(f"no formula found for {words[:60]!r}")
    if len(got) > 1 and got[0][0] - got[1][0] < 1:
        return None, [f for _, f in got[:6]]
    return got[0][1], [f for _, f in got[:4]]


def _angle(f, n):
    return not f.letters[n][1] and "angle" in f.letters[n][0]


def _by_number(f, target, vals):
    """The letter found as a number when it cannot be put alone on one side; plain numbers only."""
    c = _calc()
    if any(isinstance(v, U.Q) for v in vals.values()):
        raise _no(f"{target} cannot be put alone on one side of {f.equation}")

    def gap(x):
        env = dict(vals, **{target: x})
        return c._op(ast.Sub, X.value(f.left, env), X.value(f.right, env))
    return c.M._solve_one(gap, target)


def _values(f, env):
    """The given values, each checked against its letter's unit; a bare number is taken in that unit."""
    c, out, notes = _calc(), {}, []
    for n, v in env.items():
        what, unit, _ = f.letters[n]
        want = f.dims(n)
        have = U.split(v)[1]
        if have != want:
            if any(have):
                raise _no(f"{n} is the {what}" + (f" in {unit}" if unit else ", a plain number")
                          + f", but a value in {U.name(have)} was given"
                          + (": write a temperature as 25 °C or 298 K" if unit == "K" else ""))
            v = c._op(ast.Mult, v, _one(unit))
            notes.append(f"{n} in {unit}")
        if _angle(f, n) and abs(float(v)) > 6.3:
            raise _no(f"{n} is an angle: write {c.fmt(v)} deg for degrees")
        out[n] = v
    return out, notes


def _long(s):
    """A time in seconds nobody reads, in days or years too."""
    return "" if abs(s) < 2 * 86400 else f" ({s / 86400:.6g} days)" if abs(s) < 2 * 31557600 else \
        f" ({s / 31557600:.6g} years)"


def use(f, env, target=None, unit=None):
    """f with the values in env: solved for the letter that is missing."""
    c = _calc()
    unknown = [n for n in f.letters if n not in env and not f.letters[n][2]]
    if target is None:
        if len(unknown) != 1:
            # everything given but a constant: nothing to work out
            raise _no(("still needs " + " and ".join(f"{n} ({f.letters[n][0]})" for n in unknown) + ", all but one")
                      if unknown else "every letter has a value: leave out the one to work out")
        target = unknown[0]
    env = {n: v for n, v in env.items() if n != target}
    missing = [n for n in unknown if n != target]
    if missing:
        raise _no("still needs " + ", ".join(f"{n} ({f.letters[n][0]}" + (f" in {f.letters[n][1]})" if f.letters[n][1]
                  else ")") for n in missing))
    vals, notes = _values(f, env)
    assumed = []
    for n, (_, _, default) in f.letters.items():
        if default and n not in vals and n != target:
            vals[n] = c._Run.value(default, {})
            if n != default and default not in U.CONSTANTS or default == "g0":
                assumed.append(f"{n} = {default if default != 'g0' else '9.80665 m/s^2'}")
    try:
        many, note = X.isolate(f.left, f.right, target)
    except c.CalcError:
        return f"{f.name} ({f.equation}): {_by_number(f, target, vals)}"
    got = []
    why = None
    for m in many:
        try:
            v = X.value(m, vals)
            if (m, v) not in got:
                got.append((m, v))
        except (ArithmeticError, ValueError) as e:
            why = e
    if not got:
        raise _no(f"those values give no real {target}" + (f" ({why})" if str(why or "") else ""))
    if f.letters[target][1] or any(U.split(v)[1] != U.NONE for _, v in got):   # a length or a mass is not negative
        up = [g for g in got if float(U.split(g[1])[0]) >= 0]
        got = up or got
    want = unit or f.letters[target][1] or ("deg" if _angle(f, target) else "")
    said = []
    for m, v in got[:2]:
        if want:
            a, b, _ = U.same(v, _one(want), "converted into each other")
            v, u = c._op(ast.Div, a, b), " " + want
        else:
            u = ""
        v = int(v) if isinstance(v, Fraction) and v.denominator == 1 else v
        if c.is_exact(v) and len(c.fmt(v)) > 16:
            v = float(v)
        said.append(f"{target} = {X.show(m)} {'=' if c.is_exact(v) else '≈'} {c.fmt(v)}{u}"
                    + (_long(float(v)) if want == "s" and not unit else ""))
    extra = [note] if note else []
    if assumed:
        extra.append("with " + ", ".join(assumed))
    if notes:
        extra.append("bare numbers were read as " + ", ".join(notes))
    return f"{f.name} ({f.equation}): " + " or ".join(said) + (f" ({'; '.join(extra)})" if extra else "")


def ask(text, env, run):
    """What follows 'formula': a search, a rearrangement or a calculation."""
    t = text.strip(" .?")
    m = re.match(r"(save|define|add|create|new)\s+(.+)", t, re.I | re.S)
    if m and ":" in m.group(2):
        return save(m.group(2))
    m = re.match(r"(?:forget|delete|remove)\s+(.+)", t, re.I)
    if m:
        return forget(m.group(1))
    if re.fullmatch(r"list|all|saved|mine|ours|names?", t, re.I) or not t:
        mine = own()
        return (f"{len(mine)} saved: " + "; ".join(f"{f.name}: {f.equation}" for f in mine) + ". " if mine else
                "None saved yet. ") + f"{len(built_in())} built in: " + ", ".join(f.name for f in built_in())
    t = re.sub(r"^(?:for|of|the)\s+", "", t, flags=re.I)
    unit = None
    m = re.search(r"\s+(?:in|to)\s+([^\s]+)$", t)
    if m and _unit_like(m.group(1)):
        t, unit = t[:m.start()], m.group(1)
    target = None
    m = re.search(r"\s+for\s+([A-Za-z]\w*)$", t)
    if m:
        t, target = t[:m.start()], m.group(1)
    f, near = _pick(t, [*env, *([target] if target else [])])
    if f is None:
        return "which one? " + "; ".join(n.text() for n in near)
    if env:
        return use(f, env, target, unit)
    if target:
        many, note = X.isolate(f.left, f.right, target)
        if f.letters[target][1]:        # a mass or a length: the positive root is the one meant
            many = [m for i, m in enumerate(many) if X.neg(m) not in many[:i]]
        return f"{f.name}: " + " or ".join(f"{target} = {X.show(m)}" for m in many) + (f" ({note})" if note else "") \
            + ". " + f.text()
    return f.text()
