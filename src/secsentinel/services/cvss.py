"""Calculadora pura em stdlib para vetores CVSS v3.0/v3.1 e CVSS v4.0 (Base Score).

Os dados e algoritmos de referência CVSS v4.0 (`_CVSS_V4_LOOKUP_GLOBAL`, `_CVSS_V4_MAX_COMPOSED`,
`_CVSS_V4_MAX_SEVERITY`, derivação EQ1-EQ6 e interpolação por distância) foram portados da
implementação oficial FIRST.org (`FIRSTdotorg/cvss-v4-calculator`,
Copyright FIRST, Red Hat, and contributors — SPDX-License-Identifier: BSD-2-Clause).
"""

from __future__ import annotations

import math
import re

MAX_CVSS_VECTOR_LENGTH = 512

_CVSS_V3_PREFIX_RE = re.compile(r"^CVSS:3\.[01]/")
_CVSS_V4_PREFIX = "CVSS:4.0/"
_CVSS_TOKEN_RE = re.compile(r"^[A-Z0-9]{1,8}:[A-Za-z0-9]{1,8}$")

# Tabelas oficiais FIRST.org CVSS v3.0/v3.1 (Base Metrics)
_CVSS_V3_AV: dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_V3_AC: dict[str, float] = {"L": 0.77, "H": 0.44}
_CVSS_V3_PR_U: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_V3_PR_C: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_V3_UI: dict[str, float] = {"N": 0.85, "R": 0.62}
_CVSS_V3_CIA: dict[str, float] = {"N": 0.0, "L": 0.22, "H": 0.56}

# Domínios obrigatórios FIRST.org CVSS v4.0 (Base Metrics)
_CVSS_V4_ALLOWED: dict[str, frozenset[str]] = {
    "AV": frozenset({"N", "A", "L", "P"}),
    "AC": frozenset({"L", "H"}),
    "AT": frozenset({"N", "P"}),
    "PR": frozenset({"N", "L", "H"}),
    "UI": frozenset({"N", "P", "A"}),
    "VC": frozenset({"H", "L", "N"}),
    "VI": frozenset({"H", "L", "N"}),
    "VA": frozenset({"H", "L", "N"}),
    "SC": frozenset({"H", "L", "N"}),
    "SI": frozenset({"H", "L", "N"}),
    "SA": frozenset({"H", "L", "N"}),
}
_CVSS_V4_IMPACT_KEYS: tuple[str, ...] = ("VC", "VI", "VA", "SC", "SI", "SA")

# Níveis de distância de severidade FIRST.org CVSS v4.0 (cvss_score.js)
_V4_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}
_V4_DISTANCE_KEYS: tuple[str, ...] = (
    "AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR",
)

# Copyright FIRST, Red Hat, and contributors — SPDX-License-Identifier: BSD-2-Clause
# max_composed.js (270 MacroVector classes)
_CVSS_V4_MAX_COMPOSED_EQ1: dict[int, tuple[str, ...]] = {
    0: ("AV:N/PR:N/UI:N/",),
    1: ("AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"),
    2: ("AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"),
}
_CVSS_V4_MAX_COMPOSED_EQ2: dict[int, tuple[str, ...]] = {
    0: ("AC:L/AT:N/",),
    1: ("AC:H/AT:N/", "AC:L/AT:P/"),
}
_CVSS_V4_MAX_COMPOSED_EQ3_EQ6: dict[tuple[int, int], tuple[str, ...]] = {
    (0, 0): ("VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/",),
    (0, 1): ("VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"),
    (1, 0): ("VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"),
    (1, 1): (
        "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
        "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
        "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
        "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
        "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
    ),
    (2, 1): ("VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/",),
}
_CVSS_V4_MAX_COMPOSED_EQ4: dict[int, tuple[str, ...]] = {
    0: ("SC:H/SI:S/SA:S/",),
    1: ("SC:H/SI:H/SA:H/",),
    2: ("SC:L/SI:L/SA:L/",),
}
_CVSS_V4_MAX_COMPOSED_EQ5: dict[int, tuple[str, ...]] = {
    0: ("E:A/",),
    1: ("E:P/",),
    2: ("E:U/",),
}

# max_severity.js (profundidades máximas + 1)
_CVSS_V4_MAX_SEVERITY_EQ1: dict[int, int] = {0: 1, 1: 4, 2: 5}
_CVSS_V4_MAX_SEVERITY_EQ2: dict[int, int] = {0: 1, 1: 2}
_CVSS_V4_MAX_SEVERITY_EQ3_EQ6: dict[tuple[int, int], int] = {
    (0, 0): 7,
    (0, 1): 6,
    (1, 0): 8,
    (1, 1): 8,
    (2, 1): 10,
}
_CVSS_V4_MAX_SEVERITY_EQ4: dict[int, int] = {0: 6, 1: 5, 2: 4}

# cvss_lookup.js — tabela global oficial FIRST.org (270 MacroVetores)
_CVSS_V4_LOOKUP_GLOBAL: dict[str, float] = {
    "000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
    "002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
    "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9.0,
    "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
    "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8.0,
    "011111": 7.2, "011120": 7.0, "011121": 5.9, "011200": 8.4, "011201": 7.0, "011210": 7.1,
    "011211": 5.2, "011220": 5.0, "011221": 3.0, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9.0, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7.0, "110100": 9.0, "110101": 7.7, "110110": 7.5,
    "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3.0, "111000": 8.9, "111001": 7.8, "111010": 7.6,
    "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
    "111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3.0,
    "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
    "210011": 5.3, "210020": 6.0, "210021": 5.0, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4.0, "210120": 4.1, "210121": 2.0, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2.0, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
    "211011": 4.5, "211020": 4.0, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
    "211111": 1.8, "211120": 2.0, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
    "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1.0, "212211": 0.3, "212221": 0.1,
}

__all__ = [
    "MAX_CVSS_VECTOR_LENGTH",
    "calculate_cvss_v3_base_score",
    "calculate_cvss_v4_base_score",
    "parse_cvss_vector_score",
]


def _cvss_roundup(value: float) -> float:
    """FIRST.org CVSS v3.1 Roundup com aritmética inteira para evitar drift IEEE-754."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _js_round_tenths(value: float) -> float:
    """Equivalente a `Math.round(value * 10) / 10` em JavaScript para valores >= 0."""
    return math.floor(value * 10.0 + 0.5) / 10.0


def _parse_metrics(segments: list[str], *, strict_token: bool) -> dict[str, str] | None:
    if not segments:
        return None
    metrics: dict[str, str] = {}
    for segment in segments:
        if not segment or ":" not in segment:
            return None
        if strict_token and _CVSS_TOKEN_RE.fullmatch(segment) is None:
            return None
        key, val = segment.split(":", 1)
        if not key or not val or key in metrics:
            return None
        metrics[key] = val
    return metrics


def calculate_cvss_v3_base_score(vector: str) -> float | None:
    """Calcula o base score CVSS v3.0/v3.1 a partir do vetor padrão FIRST.org."""
    if not isinstance(vector, str) or len(vector) > MAX_CVSS_VECTOR_LENGTH:
        return None
    cleaned = vector.strip(" ")
    if not cleaned or not _CVSS_V3_PREFIX_RE.match(cleaned):
        return None
    metrics = _parse_metrics(cleaned.split("/")[1:], strict_token=True)
    if metrics is None:
        return None

    try:
        av = _CVSS_V3_AV[metrics["AV"]]
        ac = _CVSS_V3_AC[metrics["AC"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr = (_CVSS_V3_PR_U if scope == "U" else _CVSS_V3_PR_C)[metrics["PR"]]
        ui = _CVSS_V3_UI[metrics["UI"]]
        c_val = _CVSS_V3_CIA[metrics["C"]]
        i_val = _CVSS_V3_CIA[metrics["I"]]
        a_val = _CVSS_V3_CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _cvss_roundup(min(impact + exploitability, 10.0))
    return _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))


def _derive_v4_macrovector(effective: dict[str, str]) -> tuple[int, int, int, int, int, int]:
    """Deriva os 6 níveis EQ1-EQ6 conforme `macroVector()` oficial FIRST.org CVSS v4.0."""
    av, pr, ui = effective["AV"], effective["PR"], effective["UI"]
    ac, at = effective["AC"], effective["AT"]
    vc, vi, va = effective["VC"], effective["VI"], effective["VA"]
    sc, si, sa = effective["SC"], effective["SI"], effective["SA"]
    cr, ir, ar = effective["CR"], effective["IR"], effective["AR"]
    exploit = effective["E"]

    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2

    eq2 = 0 if (ac == "L" and at == "N") else 1

    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2

    if effective.get("MSI") == "S" or effective.get("MSA") == "S":
        eq4 = 0
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = 1
    else:
        eq4 = 2

    eq5 = 0 if exploit == "A" else (1 if exploit == "P" else 2)

    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = 0
    else:
        eq6 = 1

    return (eq1, eq2, eq3, eq4, eq5, eq6)


def _extract_max_vector_metrics(max_vector: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for part in max_vector.split("/"):
        if ":" in part:
            key, val = part.split(":", 1)
            parsed[key] = val
    return parsed


def _compute_v4_distances(
    effective: dict[str, str],
    eq1: int,
    eq2: int,
    eq3: int,
    eq4: int,
    eq5: int,
    eq6: int,
) -> tuple[float, float, float, float]:
    """Encontra o primeiro vetor máximo >= vetor avaliado e devolve distâncias EQ1-EQ4."""
    for eq1_m in _CVSS_V4_MAX_COMPOSED_EQ1[eq1]:
        for eq2_m in _CVSS_V4_MAX_COMPOSED_EQ2[eq2]:
            for eq36_m in _CVSS_V4_MAX_COMPOSED_EQ3_EQ6[(eq3, eq6)]:
                for eq4_m in _CVSS_V4_MAX_COMPOSED_EQ4[eq4]:
                    for eq5_m in _CVSS_V4_MAX_COMPOSED_EQ5[eq5]:
                        max_vals = _extract_max_vector_metrics(
                            eq1_m + eq2_m + eq36_m + eq4_m + eq5_m
                        )
                        diffs = {
                            k: _V4_LEVELS[k][effective[k]] - _V4_LEVELS[k][max_vals[k]]
                            for k in _V4_DISTANCE_KEYS
                        }
                        if any(d < 0.0 for d in diffs.values()):
                            continue
                        dist_eq1 = diffs["AV"] + diffs["PR"] + diffs["UI"]
                        dist_eq2 = diffs["AC"] + diffs["AT"]
                        dist_eq36 = (
                            diffs["VC"]
                            + diffs["VI"]
                            + diffs["VA"]
                            + diffs["CR"]
                            + diffs["IR"]
                            + diffs["AR"]
                        )
                        dist_eq4 = diffs["SC"] + diffs["SI"] + diffs["SA"]
                        return dist_eq1, dist_eq2, dist_eq36, dist_eq4
    return 0.0, 0.0, 0.0, 0.0


def _next_lower_eq3_eq6_score(
    eq1: int, eq2: int, eq3: int, eq4: int, eq5: int, eq6: int
) -> float | None:
    if eq3 == 0 and eq6 == 0:
        left = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if left is not None and right is not None:
            return left if left > right else right
        return left if left is not None else right
    if eq3 == 1 and eq6 == 0:
        return _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    if (eq3 == 1 and eq6 == 1) or (eq3 == 0 and eq6 == 1):
        return _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    return _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")


def calculate_cvss_v4_base_score(vector: str) -> float | None:
    """
    Calcula o Base Score exato CVSS v4.0 (CVSS-B) conforme a especificação e
    implementação oficial FIRST.org (MacroVetores EQ1-EQ6, tabela global de 270 entradas
    e interpolação de distância). Métricas opcionais Threat/Environmental/Supplemental
    sintaticamente válidas são toleradas e ignoradas no Base Score; chaves duplicadas,
    tokens malformados ou entradas com mais de 512 chars são rejeitados (*fail-closed*).
    """
    if not isinstance(vector, str) or len(vector) > MAX_CVSS_VECTOR_LENGTH:
        return None
    cleaned = vector.strip(" ")
    if not cleaned or not cleaned.startswith(_CVSS_V4_PREFIX):
        return None

    metrics = _parse_metrics(cleaned.split("/")[1:], strict_token=True)
    if metrics is None:
        return None

    for key, allowed in _CVSS_V4_ALLOWED.items():
        val = metrics.get(key)
        if val is None or val not in allowed:
            return None

    if all(metrics[k] == "N" for k in _CVSS_V4_IMPACT_KEYS):
        return 0.0

    # Base-only: E="A" e CR=IR=AR="H" (ignora métricas opcionais no cálculo CVSS-B).
    effective: dict[str, str] = {key: metrics[key] for key in _CVSS_V4_ALLOWED}
    effective["E"] = "A"
    effective["CR"] = "H"
    effective["IR"] = "H"
    effective["AR"] = "H"

    eq1, eq2, eq3, eq4, eq5, eq6 = _derive_v4_macrovector(effective)
    value = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    if value is None:
        return None

    score_eq1_next = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    score_eq2_next = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    score_eq36_next = _next_lower_eq3_eq6_score(eq1, eq2, eq3, eq4, eq5, eq6)
    score_eq4_next = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    score_eq5_next = _CVSS_V4_LOOKUP_GLOBAL.get(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    dist_eq1, dist_eq2, dist_eq36, dist_eq4 = _compute_v4_distances(
        effective, eq1, eq2, eq3, eq4, eq5, eq6
    )

    step = 0.1
    n_existing_lower = 0
    norm_sum = 0.0

    if score_eq1_next is not None:
        n_existing_lower += 1
        norm_sum += (value - score_eq1_next) * (dist_eq1 / (_CVSS_V4_MAX_SEVERITY_EQ1[eq1] * step))
    if score_eq2_next is not None:
        n_existing_lower += 1
        norm_sum += (value - score_eq2_next) * (dist_eq2 / (_CVSS_V4_MAX_SEVERITY_EQ2[eq2] * step))
    if score_eq36_next is not None:
        n_existing_lower += 1
        max_eq36 = _CVSS_V4_MAX_SEVERITY_EQ3_EQ6[(eq3, eq6)] * step
        norm_sum += (value - score_eq36_next) * (dist_eq36 / max_eq36)
    if score_eq4_next is not None:
        n_existing_lower += 1
        norm_sum += (value - score_eq4_next) * (dist_eq4 / (_CVSS_V4_MAX_SEVERITY_EQ4[eq4] * step))
    if score_eq5_next is not None:
        # Para EQ5, a distância percentual é sempre 0 no algoritmo oficial.
        n_existing_lower += 1

    mean_distance = 0.0 if n_existing_lower == 0 else norm_sum / n_existing_lower
    adjusted = max(0.0, min(10.0, value - mean_distance))
    return _js_round_tenths(adjusted)


def parse_cvss_vector_score(vector: str | None) -> float | None:
    """Despacha vetores CVSS v4.0, v3.1 e v3.0 para a calculadora correspondente."""
    if not isinstance(vector, str) or len(vector) > MAX_CVSS_VECTOR_LENGTH:
        return None
    cleaned = vector.strip(" ")
    if not cleaned:
        return None
    if cleaned.startswith(_CVSS_V4_PREFIX):
        return calculate_cvss_v4_base_score(vector)
    if _CVSS_V3_PREFIX_RE.match(cleaned):
        return calculate_cvss_v3_base_score(vector)
    return None
