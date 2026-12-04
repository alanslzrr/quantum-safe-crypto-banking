#!/usr/bin/env python3
"""Demostración docente del algoritmo de Shor con PennyLane (Fase 0 · Issue #2).

Factoriza N = 15 y N = 21 mediante Estimación Cuántica de Fase (QPE) sobre el
operador unitario de multiplicación modular U_a |y> = |a*y mod N>, deduce el
periodo r mediante fracciones continuas y recupera la clave privada d de una
instancia RSA reducida para descifrar un mensaje de prueba.
"""

from __future__ import annotations

import json
import math
import platform
import sys
from fractions import Fraction

import numpy as np
import pennylane as qml


def build_modular_mult_unitary(a: int, n_mod: int, n_target: int) -> np.ndarray:
    """Construye la matriz de permutación unitaria U_a |y> = |a*y mod N> (y < N)."""
    dim = 1 << n_target
    mat = np.zeros((dim, dim), dtype=np.complex128)
    for y in range(dim):
        y_out = (a * y) % n_mod if y < n_mod else y
        mat[y_out, y] = 1.0
    return mat


def run_qpe_order_finding(
    n_mod: int,
    a: int,
    n_estimation: int = 6,
) -> dict:
    """Ejecuta QPE en default.qubit y extrae el periodo r con fracciones continuas."""
    if math.gcd(a, n_mod) != 1:
        raise ValueError(f"a={a} no es coprimo con N={n_mod}")

    n_target = n_mod.bit_length()
    total_qubits = n_estimation + n_target
    est_wires = list(range(n_estimation))
    tgt_wires = list(range(n_estimation, total_qubits))

    u_base = build_modular_mult_unitary(a, n_mod, n_target)

    dev = qml.device("default.qubit", wires=total_qubits)

    @qml.qnode(dev)
    def circuit():
        # Estado inicial |0...0>_est |1>_tgt (el bit menos significativo de tgt en |1>)
        qml.PauliX(wires=tgt_wires[-1])
        qml.QuantumPhaseEstimation(
            u_base,
            target_wires=tgt_wires,
            estimation_wires=est_wires,
        )
        return qml.probs(wires=est_wires)

    probs = np.asarray(circuit(), dtype=float)
    top_indices = np.argsort(probs)[::-1][:8]

    candidates = []
    found_r = None
    factors = None

    for idx in top_indices:
        p = float(probs[idx])
        if p < 1e-4:
            continue
        phase = idx / (1 << n_estimation)
        frac = Fraction(phase).limit_denominator(n_mod)
        r_cand = frac.denominator
        valid_period = (r_cand > 0) and (pow(a, r_cand, n_mod) == 1)
        candidates.append(
            {
                "measured_int": int(idx),
                "bitstring": format(int(idx), f"0{n_estimation}b"),
                "probability": round(p, 6),
                "phase": round(phase, 6),
                "continued_fraction": f"{frac.numerator}/{frac.denominator}",
                "candidate_r": r_cand,
                "is_valid_period": valid_period,
            }
        )
        if valid_period and r_cand % 2 == 0 and found_r is None:
            half = pow(a, r_cand // 2, n_mod)
            if half not in (1, n_mod - 1):
                f1 = math.gcd(half - 1, n_mod)
                f2 = math.gcd(half + 1, n_mod)
                if f1 * f2 == n_mod and 1 < f1 < n_mod:
                    found_r = r_cand
                    factors = sorted([f1, f2])

    # Fallback: combinar denominadores (mcm) si solo se midió un divisor propio de r
    if factors is None:
        non_trivial = [c["candidate_r"] for c in candidates if c["candidate_r"] > 1]
        for i in range(len(non_trivial)):
            for j in range(i, len(non_trivial)):
                r_lcm = math.lcm(non_trivial[i], non_trivial[j])
                if r_lcm % 2 == 0 and pow(a, r_lcm, n_mod) == 1:
                    half = pow(a, r_lcm // 2, n_mod)
                    if half not in (1, n_mod - 1):
                        f1 = math.gcd(half - 1, n_mod)
                        f2 = math.gcd(half + 1, n_mod)
                        if f1 * f2 == n_mod and 1 < f1 < n_mod:
                            found_r = r_lcm
                            factors = sorted([f1, f2])
                            break
            if factors is not None:
                break

    if factors is None or found_r is None:
        raise RuntimeError(f"No se pudieron deducir factores no triviales para N={n_mod}, a={a}")

    return {
        "N": n_mod,
        "a": a,
        "estimation_qubits": n_estimation,
        "target_qubits": n_target,
        "total_qubits": total_qubits,
        "top_measurements": candidates,
        "period_r": found_r,
        "factors": factors,
    }


def recover_toy_rsa_key(n_mod: int, factors: list[int], e: int, plaintext: int) -> dict:
    """Recupera la clave privada RSA d a partir de los factores (p, q) y descifra c."""
    p, q = factors
    phi_n = (p - 1) * (q - 1)
    if math.gcd(e, phi_n) != 1:
        raise ValueError(f"e={e} no es coprimo con phi({n_mod})={phi_n}")
    ciphertext = pow(plaintext, e, n_mod)
    d = pow(e, -1, phi_n)
    recovered = pow(ciphertext, d, n_mod)
    assert recovered == plaintext, f"Descifrado inconsistente: {recovered} != {plaintext}"
    return {
        "N": n_mod,
        "p": p,
        "q": q,
        "phi_N": phi_n,
        "public_e": e,
        "recovered_private_d": d,
        "plaintext_m": plaintext,
        "ciphertext_c": ciphertext,
        "decrypted_m": recovered,
        "verified": recovered == plaintext,
    }


def main() -> int:
    cases = [
        {"N": 15, "a": 7, "n_estimation": 6, "e": 3, "m": 2},
        {"N": 21, "a": 2, "n_estimation": 8, "e": 5, "m": 2},
    ]

    results = []
    for case in cases:
        qpe = run_qpe_order_finding(
            n_mod=case["N"],
            a=case["a"],
            n_estimation=case["n_estimation"],
        )
        rsa = recover_toy_rsa_key(
            n_mod=case["N"],
            factors=qpe["factors"],
            e=case["e"],
            plaintext=case["m"],
        )
        results.append({"qpe": qpe, "rsa_recovery": rsa})

    report = {
        "pennylane_version": qml.__version__,
        "python_version": platform.python_version(),
        "device": "default.qubit",
        "cases": results,
        "note": (
            "Para módulos tan pequeños (N=15, phi=8; N=21, phi=12), toda unidad "
            "módulo phi(N) es autoinversa (d=e); el procedimiento algebraico "
            "N -> QPE(r) -> (p, q) -> phi(N) -> d = e^-1 mod phi(N) es idéntico "
            "al ataque general sobre RSA."
        ),
    }

    output = json.dumps(report, indent=2, ensure_ascii=False)
    print(output)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as fp:
            fp.write(output + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
