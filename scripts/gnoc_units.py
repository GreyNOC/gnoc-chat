"""gnoc_units.py - quantities with units for gnoc_calc: 5 kg * 9.81 m/s^2 is 49.05 N, and 5 kg + 3 m is refused.

A quantity is a number and its powers of the base units. Factors are exact fractions where the unit is defined
exactly (an inch is 0.0254 m), so a conversion does not pick up rounding. Constants are CODATA 2018 / the 2019 SI.
"""
import math
from fractions import Fraction as Fr

BASE = ("m", "kg", "s", "A", "K", "mol", "cd", "bit")
NONE = (0,) * len(BASE)


class UnitError(ValueError):
    pass


def _d(**p):
    return tuple(Fr(p.get(b, 0)) for b in BASE)


class Q:
    """A value in base units and its dimensions. A dimensionless result goes back to a plain number (make)."""
    __slots__ = ("v", "d")

    def __init__(self, v, d):
        self.v, self.d = v, tuple(d)


def make(v, d):
    return Q(v, d) if any(d) else v


def split(x):
    return (x.v, x.d) if isinstance(x, Q) else (x, NONE)


def same(a, b, what="added or compared"):
    (av, ad), (bv, bd) = split(a), split(b)
    if ad != bd:
        raise UnitError(f"the units do not match: {name(ad)} and {name(bd)} cannot be {what}")
    return av, bv, ad


_L, _M, _T = _d(m=1), _d(kg=1), _d(s=1)
_N, _J, _W, _PA = _d(kg=1, m=1, s=-2), _d(kg=1, m=2, s=-2), _d(kg=1, m=2, s=-3), _d(kg=1, m=-1, s=-2)
_V = _d(kg=1, m=2, s=-3, A=-1)
_BYTE = 8

# units that take SI prefixes: symbol -> (factor, dimensions)
_SI = {"m": (1, _L), "g": (Fr(1, 1000), _M), "s": (1, _T), "A": (1, _d(A=1)), "K": (1, _d(K=1)),
       "mol": (1, _d(mol=1)), "cd": (1, _d(cd=1)), "N": (1, _N), "J": (1, _J), "W": (1, _W), "Pa": (1, _PA),
       "V": (1, _V), "Hz": (1, _d(s=-1)), "C": (1, _d(A=1, s=1)), "ohm": (1, _d(kg=1, m=2, s=-3, A=-2)),
       "F": (1, _d(kg=-1, m=-2, s=4, A=2)), "H": (1, _d(kg=1, m=2, s=-2, A=-2)), "T": (1, _d(kg=1, s=-2, A=-1)),
       "Wb": (1, _d(kg=1, m=2, s=-2, A=-1)), "S": (1, _d(kg=-1, m=-2, s=3, A=2)), "Bq": (1, _d(s=-1)),
       "Gy": (1, _d(m=2, s=-2)), "Sv": (1, _d(m=2, s=-2)), "eV": (Fr("1.602176634e-19"), _J),
       "Wh": (3600, _J), "Ah": (3600, _d(A=1, s=1)), "L": (Fr(1, 1000), _d(m=3)), "l": (Fr(1, 1000), _d(m=3)),
       "bar": (100000, _PA), "cal": (Fr("4.184"), _J), "pc": (3.0856775814913673e16, _L)}
_PREFIX = {"Y": 24, "Z": 21, "E": 18, "P": 15, "T": 12, "G": 9, "M": 6, "k": 3, "h": 2, "da": 1, "d": -1, "c": -2,
           "m": -3, "u": -6, "µ": -6, "μ": -6, "n": -9, "p": -12, "f": -15, "a": -18}
_INCH = Fr("0.0254")
_LB = Fr("0.45359237")
_G0 = Fr("9.80665")
_PLAIN = {
    "inch": (_INCH, _L), "ft": (12 * _INCH, _L), "yd": (36 * _INCH, _L), "mi": (Fr("1609.344"), _L),
    "nmi": (1852, _L), "au": (149597870700, _L), "AU": (149597870700, _L), "ly": (9460730472580800, _L),
    "angstrom": (Fr(1, 10**10), _L), "Å": (Fr(1, 10**10), _L), "micron": (Fr(1, 10**6), _L),
    "min": (60, _T), "h": (3600, _T), "hr": (3600, _T), "day": (86400, _T), "week": (604800, _T),
    "year": (31557600, _T), "yr": (31557600, _T),
    "tonne": (1000, _M), "lb": (_LB, _M), "lbs": (_LB, _M), "oz": (_LB / 16, _M), "st": (14 * _LB, _M),
    "u": (Fr("1.66053906660e-27"), _M), "Da": (Fr("1.66053906660e-27"), _M),
    "lbf": (_LB * _G0, _N), "kgf": (_G0, _N), "dyn": (Fr(1, 10**5), _N), "erg": (Fr(1, 10**7), _J),
    "atm": (101325, _PA), "psi": (_LB * _G0 / _INCH**2, _PA), "mmHg": (Fr("133.322387415"), _PA),
    "torr": (Fr(101325, 760), _PA), "hp": (Fr("745.69987158227022"), _W), "BTU": (Fr("1055.05585262"), _J),
    "mph": (Fr("0.44704"), _d(m=1, s=-1)), "kph": (Fr(5, 18), _d(m=1, s=-1)), "kmh": (Fr(5, 18), _d(m=1, s=-1)),
    "knot": (Fr(1852, 3600), _d(m=1, s=-1)), "kn": (Fr(1852, 3600), _d(m=1, s=-1)),
    "acre": (Fr("4046.8564224"), _d(m=2)), "ha": (10000, _d(m=2)), "gal": (Fr("0.003785411784"), _d(m=3)),
    "qt": (Fr("0.000946352946"), _d(m=3)), "pt": (Fr("0.000473176473"), _d(m=3)),
    "cup": (Fr("0.0002365882365"), _d(m=3)), "tbsp": (Fr("0.00001478676478125"), _d(m=3)),
    "tsp": (Fr("0.00000492892159375"), _d(m=3)), "floz": (Fr("0.0000295735295625"), _d(m=3)),
    "cc": (Fr(1, 10**6), _d(m=3)), "gauss": (Fr(1, 10**4), _d(kg=1, s=-2, A=-1)), "rpm": (Fr(1, 60), _d(s=-1)),
    "Nm": (1, _J), "rad": (1, NONE), "deg": (math.pi / 180, NONE), "rev": (2 * math.pi, NONE),
    "bit": (1, _d(bit=1)), "byte": (8, _d(bit=1)), "B": (8, _d(bit=1)),
}
for _i, _p in enumerate("kMGTP", 1):        # kB is 1000 bytes and KiB 1024; mb, gb as typed mean bytes, Mb is bits
    _PLAIN[_p + "B"] = (_BYTE * 1000**_i, _d(bit=1))
    _PLAIN[_p.upper() + "iB"] = (_BYTE * 1024**_i, _d(bit=1))
    _PLAIN[_p + "b"] = (1000**_i, _d(bit=1))
    _PLAIN[_p + "bps"] = (1000**_i, _d(bit=1, s=-1))
    _PLAIN[_p.lower() + "b"] = (_BYTE * 1000**_i, _d(bit=1))
_PLAIN["KB"] = _PLAIN["kB"]
_PLAIN["bps"] = (1, _d(bit=1, s=-1))
_PLAIN["kbps"] = (1000, _d(bit=1, s=-1))

_WORDS = {"metre": "m", "meter": "m", "gram": "g", "gramme": "g", "second": "s", "sec": "s", "amp": "A",
          "ampere": "A", "kelvin": "K", "mole": "mol", "newton": "N", "joule": "J", "watt": "W", "pascal": "Pa",
          "volt": "V", "hertz": "Hz", "coulomb": "C", "farad": "F", "henry": "H", "tesla": "T", "litre": "L",
          "liter": "L", "calorie": "cal", "electronvolt": "eV", "parsec": "pc"}
_LONG_PREFIX = {"tera": "T", "giga": "G", "mega": "M", "kilo": "k", "hecto": "h", "deci": "d", "centi": "c",
                "milli": "m", "micro": "u", "nano": "n", "pico": "p", "femto": "f"}
_PLAIN_WORDS = {"foot": "ft", "feet": "ft", "yard": "yd", "mile": "mi", "minute": "min", "hour": "h", "pound": "lb",
                "ounce": "oz", "stone": "st", "gallon": "gal", "quart": "qt", "pint": "pt",
                "horsepower": "hp", "atmosphere": "atm", "lightyear": "ly", "hectare": "ha", "degree": "deg",
                "radian": "rad", "inches": "inch", "revolution": "rev", "tablespoon": "tbsp", "teaspoon": "tsp",
                "btu": "BTU", "hrs": "h", "yrs": "yr", "kgs": "kg", "kwh": "kWh", "hz": "Hz", "khz": "kHz", "mhz": "MHz", "ghz": "GHz", "kj": "kJ",
                "Ω": "ohm", "Ω": "ohm", "kcal": "kcal"}

# name -> (value, dimensions, what it is). c is exact; h alone is an hour, so Planck's constant is h_planck.
CONSTANTS = {
    "c": (299792458, _d(m=1, s=-1)), "G": (6.67430e-11, _d(m=3, kg=-1, s=-2)),
    "h_planck": (6.62607015e-34, _d(kg=1, m=2, s=-1)), "hbar": (1.054571817646156e-34, _d(kg=1, m=2, s=-1)),
    "k_B": (1.380649e-23, _d(kg=1, m=2, s=-2, K=-1)), "N_A": (6.02214076e23, _d(mol=-1)),
    "R": (8.31446261815324, _d(kg=1, m=2, s=-2, K=-1, mol=-1)), "q_e": (1.602176634e-19, _d(A=1, s=1)),
    "m_e": (9.1093837015e-31, _M), "m_p": (1.67262192369e-27, _M), "m_n": (1.67492749804e-27, _M),
    "eps0": (8.8541878128e-12, _d(kg=-1, m=-3, s=4, A=2)), "mu0": (1.25663706212e-6, _d(kg=1, m=1, s=-2, A=-2)),
    "k_e": (8.9875517923e9, _d(kg=1, m=3, s=-4, A=-2)), "sigma_sb": (5.670374419e-8, _d(kg=1, s=-3, K=-4)),
    "g0": (_G0, _d(m=1, s=-2)), "M_sun": (1.98847e30, _M), "M_earth": (5.9722e24, _M), "R_earth": (6371000, _L),
    "a_0": (5.29177210903e-11, _L), "Ry": (2.1798723611035e-18, _J), "F_faraday": (96485.33212, _d(A=1, s=1, mol=-1)),
}


def unit(word):
    """(factor, dimensions) of a unit by symbol or name, else None."""
    w = str(word or "")
    for cand in (w, w[:-1] if len(w) > 3 and w.endswith("s") else None):
        if not cand:
            continue
        low = cand.lower()
        cand = _PLAIN_WORDS.get(cand) or _PLAIN_WORDS.get(low) or _WORDS.get(low) or cand
        if cand in _SI:
            return _SI[cand]
        if cand in _PLAIN:
            return _PLAIN[cand]
        for p, e in _PREFIX.items():
            if cand.startswith(p) and cand[len(p):] in _SI:
                f, d = _SI[cand[len(p):]]
                return f * Fr(10) ** e, d
        for p, sym in _LONG_PREFIX.items():
            if low.startswith(p):
                rest = low[len(p):]
                if rest in _WORDS:
                    return unit(sym + _WORDS[rest])
                if rest in ("byte", "bit"):
                    f, d = _PLAIN[rest]
                    return f * Fr(10) ** _PREFIX[sym], d
        if low in _PLAIN and len(low) > 2:
            return _PLAIN[low]
    return None


def lookup(word):
    """The quantity a name stands for: a constant first, then a unit. None when it is neither."""
    got = CONSTANTS.get(word) or unit(word)
    return make(*got) if got else None


_NAMED = [("N", _N), ("J", _J), ("W", _W), ("Pa", _PA), ("V", _V), ("C", _SI["C"][1]), ("ohm", _SI["ohm"][1]),
          ("F", _SI["F"][1]), ("H", _SI["H"][1]), ("T", _SI["T"][1]), ("Wb", _SI["Wb"][1]), ("S", _SI["S"][1]),
          ("Hz", _SI["Hz"][1])]


def name(d):
    """The SI name of some dimensions: N, J, m/s^2, kg*m^2/s."""
    d = tuple(d)
    if not any(d):
        return "a plain number"
    for n, dims in _NAMED:
        if d == dims:
            return n
    up = "*".join(b if p == 1 else f"{b}^{_exp(p)}" for b, p in zip(BASE, d) if p > 0)
    down = [b if p == -1 else f"{b}^{_exp(-p)}" for b, p in zip(BASE, d) if p < 0]
    return (up or "1") + "".join("/" + x for x in down)


def _exp(p):
    p = Fr(p)
    return str(p) if p.denominator == 1 else f"({p})"
