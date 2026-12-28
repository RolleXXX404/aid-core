#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""AID Labs H70. Независимая сверка hw opp на DTB RK3588 из Debian 6.12.117-1."""

import argparse
from fractions import Fraction
import json
from pathlib import Path
import subprocess


def read(*args):
    return subprocess.check_output(["fdtget", *args], text=True, timeout=10).splitlines()


def cells(dtb, node, *names):
    keys = [arg for name in names for arg in (node, name)]
    return [list(map(int, row.split())) for row in read("-t", "u", dtb, *keys)]


def rounded(value):
    return int(value + Fraction(1, 2))


def reference(dtb):
    # Имена и топология фиксированы для этой выборки. Читаем свойства
    # через libfdt, независимо от обхода дерева и группировки в aidctl.
    tables = {}
    for cluster in range(3):
        node = f"/opp-table-cluster{cluster}"
        if "opp-shared" not in read("-p", dtb, node):
            raise ValueError(f"{dtb}: нет opp-shared в {node}")
        [[handle]] = cells(dtb, node, "phandle")
        points = []
        for child in read("-l", dtb, node):
            (hi, lo), (uv, low, high) = cells(dtb, f"{node}/{child}", "opp-hz", "opp-microvolt")
            if not 0 < low <= uv <= high:
                raise ValueError(f"{dtb}: напряжение {child}")
            points.append((hi << 32 | lo, uv))
        tables[handle] = sorted(points)

    cpus = []
    for i in range(8):
        node = f"/cpus/cpu@{i * 256:x}"
        [mpidr], [handle], [dmips], [coeff] = cells(
            dtb, node, "reg", "operating-points-v2", "capacity-dmips-mhz", "dynamic-power-coefficient"
        )
        cpus.append((mpidr, handle, dmips, coeff))

    best = max(dmips * tables[h][-1][0] for _, h, dmips, _ in cpus)
    domains = []
    for handle, points in sorted(tables.items()):
        members = []
        peak = points[-1][0]
        for mpidr, h, dmips, coeff in cpus:
            if h != handle:
                continue
            capacity = Fraction(1024 * dmips * peak, best)
            opps = []
            for hz, uv in points:
                power = coeff * Fraction(uv, 10**6) ** 2 * Fraction(hz, 10**6)
                opps.append(dict(hz=hz, microvolt=uv, dt_capacity=rounded(capacity * hz / peak),
                                 dynamic_microwatt=rounded(power)))
            members.append(dict(mpidr=mpidr, capacity_dmips_mhz=dmips,
                                dynamic_power_coefficient=coeff, opps=opps))
        members.sort(key=lambda member: member["mpidr"])
        domains.append(dict(phandle=handle, shared=True, max_hz=peak, cpus=members))
    return domains


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dtbs", type=Path, nargs="+")
    parser.add_argument("--aidctl", type=Path, default=Path("target/debug/aidctl"))
    args = parser.parse_args()
    count = 0
    for dtb in args.dtbs:
        expected = reference(dtb)
        output = subprocess.check_output(
            [args.aidctl, "--json", "hw", "opp", dtb.resolve()], timeout=30
        )
        domains = json.loads(output)["data"]["domains"]
        if domains != expected:
            raise ValueError(f"{dtb}: таблицы hw opp расходятся с расчётом по libfdt")
        count += sum(len(c["opps"]) for d in domains for c in d["cpus"])
    print(f"Проверено DTB {len(args.dtbs)}, пар ЦП и OPP {count}")


if __name__ == "__main__":
    main()
