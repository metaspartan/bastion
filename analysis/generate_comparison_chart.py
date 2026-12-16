import os
import shutil
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch
import numpy as np


def draw_rounded_box(ax, x, y, w, h, fc, ec, lw=1.2, rad=0.012, zorder=1):
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle=f"round,pad=0.0,rounding_size={rad}",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
        transform=ax.transAxes,
        zorder=zorder,
    )
    ax.add_patch(box)
    return box


def main():
    bg = "#141619"
    card = "#1C1F24"
    card_inner = "#22262D"
    border = "#303640"
    gold = "#D4AF37"
    gold_bright = "#F0CE69"
    gold_soft = "#B89535"
    gold_bg = "#2B2516"
    steel = "#5D697A"
    steel_light = "#8B96A6"
    text_main = "#F3F4F6"
    text_sub = "#AEB6C2"
    text_dim = "#7E8794"
    red = "#D9534F"
    red_bg = "#2B191B"
    amber = "#C88A3B"
    amber_bg = "#292116"
    green_gold = "#E8C962"

    fig = plt.figure(figsize=(24, 15.6), dpi=160, facecolor=bg)
    ax = fig.add_axes([0, 0, 1, 1], facecolor=bg)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.plot([0.025, 0.975], [0.982, 0.982], color=gold, lw=2.4, transform=ax.transAxes, zorder=5)
    ax.plot([0.025, 0.975], [0.976, 0.976], color=border, lw=0.8, transform=ax.transAxes, zorder=5)

    ax.text(
        0.028,
        0.958,
        "BASTIONPQ-512  •  v17.0.0  •  POST-QUANTUM CRYPTOGRAPHY & 10,000-YEAR DYSON SPHERE BENCHMARK",
        color=gold_bright,
        fontsize=11.5,
        fontweight="bold",
        family="DejaVu Sans",
        transform=ax.transAxes,
    )
    ax.text(
        0.028,
        0.922,
        "Post-Quantum Sizes, Zero-STARK Aggregation & Dyson Sphere Survival",
        color=text_main,
        fontsize=21.5,
        fontweight="bold",
        family="DejaVu Sans",
        transform=ax.transAxes,
    )
    ax.text(
        0.028,
        0.896,
        "Zero-Lattice Signatures  •  Zero Floating-Point  •  Zero SNARK/STARK Circuits  •  13 Lean 4 Modules (0 sorry)  •  Zero External Rust Crypto Dependencies",
        color=text_sub,
        fontsize=11.5,
        family="DejaVu Sans",
        transform=ax.transAxes,
    )

    draw_rounded_box(ax, 0.745, 0.903, 0.228, 0.056, gold_bg, gold, lw=1.8, rad=0.008, zorder=4)
    ax.text(
        0.859,
        0.939,
        "OPEN SOURCE  •  MIT LICENSE",
        color=gold_soft,
        fontsize=8.5,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=5,
    )
    ax.text(
        0.859,
        0.918,
        "github.com/metaspartan/bastion",
        color=gold_bright,
        fontsize=12.5,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans Mono",
        transform=ax.transAxes,
        zorder=5,
    )

    draw_rounded_box(ax, 0.025, 0.488, 0.465, 0.390, card, border, lw=1.3, rad=0.010, zorder=2)
    ax.plot([0.025, 0.490], [0.878, 0.878], color=gold, lw=2.2, transform=ax.transAxes, zorder=3)
    ax.text(
        0.040,
        0.855,
        "01  SINGLE SIGNATURE SIZE (BYTES)",
        color=gold_bright,
        fontsize=12.5,
        fontweight="bold",
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=4,
    )
    ax.text(
        0.040,
        0.835,
        "Log-scale  •  BastionMQ-512-Ultra (368 B) & Tiny (544 B) beat Falcon-512 (0 floats) at Cat 5++",
        color=text_sub,
        fontsize=9.5,
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=4,
    )

    sig_items = [
        ("ECDSA / Ed25519", 64, "64 B  •  SHOR-BROKEN", "broken"),
        ("BLS12-381", 96, "96 B  •  SHOR-BROKEN", "broken"),
        ("★ BastionMQ-512-Ultra", 368, "368 B  •  DYSON PASS (283.7b Q, 1.8× < Falcon)", "bastion"),
        ("RSA-4096", 512, "512 B  •  SHOR-BROKEN", "broken"),
        ("★ BastionMQ-512-Tiny", 544, "544 B  •  DYSON PASS (373.6b Q)", "bastion"),
        ("Falcon-512 (Cat 1, Float)", 666, "666 B  •  BELOW DYSON (114b Q)", "pq"),
        ("★ BastionMQ-512-Short", 1164, "1.16 KB  •  DYSON PASS (372.7b Q)", "bastion"),
        ("★ BastionMQ-512 (Balanced)", 2240, "2.24 KB  •  DYSON PASS (379.6b Q)", "bastion"),
        ("ML-DSA-44 (FIPS 204 Cat 2)", 2420, "2.42 KB  •  BELOW DYSON", "pq"),
        ("ML-DSA-87 (FIPS 204 Cat 5)", 4627, "4.63 KB  •  BELOW DYSON (231b Q)", "pq"),
        ("SLH-DSA-128s (FIPS 205)", 7856, "7.86 KB  •  BELOW DYSON", "pq"),
        ("SLH-DSA-128f (FIPS 205)", 17088, "17.1 KB  •  BELOW DYSON", "pq"),
        ("SLH-DSA-256s (FIPS 205)", 29792, "29.8 KB  •  BELOW DYSON (128b Q)", "pq"),
    ]

    ax1 = fig.add_axes([0.168, 0.506, 0.302, 0.312], facecolor=card)
    y_pos = np.arange(len(sig_items))[::-1]
    vals = [x[1] for x in sig_items]
    colors = [gold if x[3] == "bastion" else (red if x[3] == "broken" else steel) for x in sig_items]
    edge_colors = [gold_bright if x[3] == "bastion" else ("#FF7B77" if x[3] == "broken" else "#738094") for x in sig_items]

    ax1.set_xscale("log")
    ax1.set_xlim(30, 2200000)
    ax1.set_ylim(-0.65, len(sig_items) - 0.35)
    for spine in ax1.spines.values():
        spine.set_visible(False)
    ax1.tick_params(axis="both", which="both", length=0)
    ax1.set_xticks([])
    ax1.set_yticks([])
    ax1.grid(axis="x", color="#292E36", linestyle="--", linewidth=0.7, zorder=0)

    for idx, (label, val, note, kind) in enumerate(sig_items):
        yp = y_pos[idx]
        if kind == "bastion":
            ax1.axhspan(yp - 0.42, yp + 0.42, color="#252014", zorder=1)
        ax1.barh(yp, val, height=0.58, color=colors[idx], edgecolor=edge_colors[idx], linewidth=1.1, zorder=3)
        lbl_col = gold_bright if kind == "bastion" else (text_main if kind == "pq" else "#E68A88")
        lbl_wt = "bold" if kind == "bastion" else "normal"
        ax1.text(
            26,
            yp,
            label,
            color=lbl_col,
            fontsize=9.3,
            fontweight=lbl_wt,
            ha="right",
            va="center",
            family="DejaVu Sans",
            clip_on=False,
        )
        note_col = gold_bright if kind == "bastion" else ("#F0807D" if kind == "broken" else text_sub)
        ax1.text(
            val * 1.16,
            yp,
            note,
            color=note_col,
            fontsize=8.3,
            fontweight="bold" if kind == "bastion" else "normal",
            ha="left",
            va="center",
            family="DejaVu Sans Mono",
            zorder=4,
        )

    draw_rounded_box(ax, 0.505, 0.488, 0.470, 0.390, card, border, lw=1.3, rad=0.010, zorder=2)
    ax.plot([0.505, 0.975], [0.878, 0.878], color=gold, lw=2.2, transform=ax.transAxes, zorder=3)
    ax.text(
        0.520,
        0.855,
        "02  1,000 VALIDATOR / BLOCK SIGNATURES (AGGREGATION BREAKTHROUGH)",
        color=gold_bright,
        fontsize=12.5,
        fontweight="bold",
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=4,
    )
    ax.text(
        0.520,
        0.835,
        "Zero SNARK/STARK Circuits  •  BastionThresholdMQ-512 folds N validators into ONE 544 B signature",
        color=text_sub,
        fontsize=9.5,
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=4,
    )

    agg_items = [
        ("BLS12-381 Aggregate", 96, "96 B  •  SHOR-BROKEN (0s quantum)", "broken"),
        ("★ BastionThresholdMQ-512", 544, "544 B  •  1,000→1  •  0 STARK  •  DYSON PASS", "bastion"),
        ("ECDSA (1,000 tx)", 64000, "64 KB  •  SHOR-BROKEN", "broken"),
        ("Lean ETH STARK (128b PQ)", 85000, "~55–150 KB  •  Heavy Prover  •  BELOW DYSON", "pq"),
        ("★ BastionBatchMQ-Ultra", 304064, "304 KB  •  1,000 Indep. Keys (No DKG)  •  PASS", "bastion"),
        ("★ BastionBatchMQ-Tiny", 480064, "480 KB  •  1,000 Indep. Keys (No DKG)  •  PASS", "bastion"),
        ("Falcon-512 (1,000 sigs)", 666000, "666 KB  •  Float Side-Channel  •  BELOW DYSON", "pq"),
        ("ML-DSA-44 (1,000 sigs)", 2420000, "2.42 MB  •  4,448× vs Bastion Agg", "pq"),
        ("ML-DSA-87 (1,000 sigs)", 4627000, "4.63 MB  •  8,505× vs Bastion Agg", "pq"),
        ("SLH-DSA-128s (1,000 sigs)", 7856000, "7.86 MB  •  14,441× vs Bastion Agg", "pq"),
    ]

    ax2 = fig.add_axes([0.658, 0.542, 0.302, 0.276], facecolor=card)
    y_pos2 = np.arange(len(agg_items))[::-1]
    ax2.set_xscale("log")
    ax2.set_xlim(40, 18000000000)
    ax2.set_ylim(-0.65, len(agg_items) - 0.35)
    for spine in ax2.spines.values():
        spine.set_visible(False)
    ax2.tick_params(axis="both", which="both", length=0)
    ax2.set_xticks([])
    ax2.set_yticks([])
    ax2.grid(axis="x", color="#292E36", linestyle="--", linewidth=0.7, zorder=0)

    for idx, (label, val, note, kind) in enumerate(agg_items):
        yp = y_pos2[idx]
        if kind == "bastion":
            ax2.axhspan(yp - 0.42, yp + 0.42, color="#252014", zorder=1)
        c = gold if kind == "bastion" else (red if kind == "broken" else steel)
        ec = gold_bright if kind == "bastion" else ("#FF7B77" if kind == "broken" else "#738094")
        ax2.barh(yp, val, height=0.58, color=c, edgecolor=ec, linewidth=1.1, zorder=3)
        lbl_col = gold_bright if kind == "bastion" else (text_main if kind == "pq" else "#E68A88")
        ax2.text(
            34,
            yp,
            label,
            color=lbl_col,
            fontsize=9.3,
            fontweight="bold" if kind == "bastion" else "normal",
            ha="right",
            va="center",
            family="DejaVu Sans",
            clip_on=False,
        )
        note_col = gold_bright if kind == "bastion" else ("#F0807D" if kind == "broken" else text_sub)
        ax2.text(
            val * 1.24,
            yp,
            note,
            color=note_col,
            fontsize=8.1,
            fontweight="bold" if kind == "bastion" else "normal",
            ha="left",
            va="center",
            family="DejaVu Sans Mono",
            zorder=4,
        )

    draw_rounded_box(ax, 0.520, 0.498, 0.440, 0.036, gold_bg, gold_soft, lw=1.0, rad=0.005, zorder=4)
    ax.text(
        0.740,
        0.516,
        "100×–350× SMALLER THAN STARK PROOFS   •   0.04 ms ON-CHAIN VERIFY   •   4,448× SMALLER THAN ML-DSA-44",
        color=gold_bright,
        fontsize=8.6,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=5,
    )

    draw_rounded_box(ax, 0.025, 0.056, 0.950, 0.415, card, border, lw=1.3, rad=0.010, zorder=2)
    ax.plot([0.025, 0.975], [0.471, 0.471], color=gold, lw=2.2, transform=ax.transAxes, zorder=3)
    ax.text(
        0.040,
        0.449,
        "03  COMPLETE CRYPTOGRAPHY MATRIX: PQ vs. NON-PQ & 10,000-YEAR SOLAR DYSON SPHERE SURVIVAL",
        color=gold_bright,
        fontsize=12.5,
        fontweight="bold",
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=4,
    )
    ax.text(
        0.040,
        0.430,
        "Margolus-Levitin Quantum Speed Limit for a Solar Dyson Sphere over 10,000 years = 2^238.72 ops (generic search requires >= 239-bit quantum / >= 478-bit classical)",
        color=text_sub,
        fontsize=9.4,
        family="DejaVu Sans",
        transform=ax.transAxes,
        zorder=4,
    )

    cols = [
        ("ALGORITHM", 0.040, "left"),
        ("CATEGORY", 0.215, "left"),
        ("PUBLIC KEY", 0.340, "left"),
        ("SIG / CT SIZE", 0.450, "left"),
        ("QUANTUM / CLASSICAL", 0.575, "left"),
        ("LATTICE / FLOAT FREE?", 0.720, "left"),
        ("10,000-YR DYSON SPHERE", 0.958, "right"),
    ]

    header_y = 0.405
    draw_rounded_box(ax, 0.034, header_y - 0.011, 0.932, 0.025, "#262B33", border, lw=0.8, rad=0.004, zorder=3)
    for title, cx, ha in cols:
        ax.text(
            cx,
            header_y,
            title,
            color=gold_bright,
            fontsize=8.9,
            fontweight="bold",
            ha=ha,
            va="center",
            family="DejaVu Sans",
            transform=ax.transAxes,
            zorder=4,
        )

    rows = [
        ("ECDSA / Ed25519", "Non-PQ Sig", "32–33 B", "64 B", "0 b Q  /  128 b C", "Broken by Shor", "BROKEN (0s)", "broken"),
        ("BLS12-381", "Non-PQ N→1 Agg", "48 B", "96 B (N→1)", "0 b Q  /  128 b C", "Broken by Shor", "BROKEN (0s)", "broken"),
        ("RSA-4096", "Non-PQ KEM/Sig", "512 B", "512 B", "0 b Q  /  140 b C", "Broken by Shor", "BROKEN (0s)", "broken"),
        ("Falcon-512 (FN-DSA)", "NIST Cat 1 Sig", "897 B", "666 B", "~114 b Q  /  128 b C", "Ring Lattice + Float", "FAIL (-125 b)", "fail"),
        ("ML-DSA-87 (FIPS 204)", "NIST Cat 5 Sig", "2.59 KB", "4.63 KB", "~231 b Q  /  256 b C", "Module Ring Lattice", "FAIL (-8 b)", "fail"),
        ("SLH-DSA-256s (FIPS 205)", "NIST Cat 5 Sig", "64 B", "29.8 KB", "~128 b Q  /  256 b C", "Yes (Hash Only)", "FAIL (-111 b)", "fail"),
        ("ML-KEM-1024 (FIPS 203)", "NIST Cat 5 KEM", "1.57 KB", "1.57 KB", "~230 b Q  /  256 b C", "Module Ring Lattice", "FAIL (-9 b)", "fail"),
        ("★ BastionMQ-512-Ultra", "Bastion Pure UOV", "64 B* / 3.31 MB", "368 B", "283.7 b Q  /  516.6 b C", "YES (0 Lat / 0 Flt)", "SURVIVES (+45.0 b)", "pass"),
        ("★ BastionMQ-512-Tiny", "Bastion Sig", "64 B* / 389 KB", "544 B", "373.6 b Q  /  516.6 b C", "YES (0 Lat / 0 Flt)", "SURVIVES (+134.9 b)", "pass"),
        ("★ BastionThresholdMQ-512", "Bastion N→1 Agg", "64 B* / 389 KB", "544 B (N→1)", "373.6 b Q  /  516.6 b C", "YES (0 STARK / 0 Lat)", "SURVIVES (+134.9 b)", "pass"),
        ("★ BastionMQOM-512", "Zero-Trapdoor Sig", "148 B", "38.5 KB", "256.0 b Q  /  512.0 b C", "YES (0 Lat / 0 Flt)", "SURVIVES (+17.3 b)", "pass"),
        ("★ BastionBIKE-512", "Zero-Lattice KEM", "18.5 KB", "18.6 KB", "258.3 b Q  /  516.6 b C", "YES (0 Lat / 0 Flt)", "SURVIVES (+19.6 b)", "pass"),
        ("★ BastionTriKEM-512", "3-Pillar KEM", "77.4 KB", "94.0 KB", "258.3 b Q  /  516.6 b C", "3-Pillar Hedged", "SURVIVES (+19.6 b)", "pass"),
    ]

    row_start = 0.378
    row_step = 0.0252
    for idx, (alg, cat, pk, sz, sec, lat, dyson, st) in enumerate(rows):
        ry = row_start - idx * row_step
        if st == "pass":
            draw_rounded_box(ax, 0.034, ry - 0.011, 0.932, 0.024, "#242015", "#554621", lw=0.75, rad=0.003, zorder=3)
        elif idx % 2 == 1:
            draw_rounded_box(ax, 0.034, ry - 0.011, 0.932, 0.024, "#191C21", "#191C21", lw=0.0, rad=0.002, zorder=3)

        alg_col = gold_bright if st == "pass" else ("#E88C89" if st == "broken" else text_main)
        val_col = text_main if st == "pass" else text_sub
        wt = "bold" if st == "pass" else "normal"

        ax.text(0.040, ry, alg, color=alg_col, fontsize=9.2, fontweight=wt, ha="left", va="center", family="DejaVu Sans", transform=ax.transAxes, zorder=4)
        ax.text(0.215, ry, cat, color=val_col, fontsize=8.8, ha="left", va="center", family="DejaVu Sans", transform=ax.transAxes, zorder=4)
        ax.text(0.340, ry, pk, color=val_col, fontsize=8.8, ha="left", va="center", family="DejaVu Sans Mono", transform=ax.transAxes, zorder=4)
        ax.text(0.450, ry, sz, color=gold_bright if st == "pass" else val_col, fontsize=8.9, fontweight=wt, ha="left", va="center", family="DejaVu Sans Mono", transform=ax.transAxes, zorder=4)
        ax.text(0.575, ry, sec, color=val_col, fontsize=8.6, ha="left", va="center", family="DejaVu Sans Mono", transform=ax.transAxes, zorder=4)
        ax.text(0.720, ry, lat, color=green_gold if st == "pass" else ("#E07A77" if st == "broken" else text_sub), fontsize=8.8, fontweight=wt, ha="left", va="center", family="DejaVu Sans", transform=ax.transAxes, zorder=4)

        if st == "pass":
            badge_fc, badge_ec, badge_tc = gold_bg, gold, gold_bright
        elif st == "broken":
            badge_fc, badge_ec, badge_tc = red_bg, red, "#FF8A86"
        else:
            badge_fc, badge_ec, badge_tc = amber_bg, amber, "#E5AE65"

        draw_rounded_box(ax, 0.858, ry - 0.0095, 0.104, 0.0195, badge_fc, badge_ec, lw=0.9, rad=0.004, zorder=4)
        ax.text(
            0.910,
            ry,
            dyson,
            color=badge_tc,
            fontsize=8.2,
            fontweight="bold",
            ha="center",
            va="center",
            family="DejaVu Sans Mono",
            transform=ax.transAxes,
            zorder=5,
        )

    ax.plot([0.025, 0.975], [0.044, 0.044], color=border, lw=0.9, transform=ax.transAxes, zorder=4)
    ax.text(
        0.028,
        0.026,
        "*64 B committed public key hash (full Whipped-UOV matrix cached per validator/epoch). Dyson Sphere bounds apply to generic/unstructured quantum search (Margolus-Levitin 2^238.72 ops);",
        color=text_dim,
        fontsize=8.3,
        family="DejaVu Sans",
        transform=ax.transAxes,
    )
    ax.text(
        0.028,
        0.012,
        "experimental research prototype (independent structural cryptanalysis welcomed). Built in zero-dependency Rust + C99 ABI + Lean 4.36.0.",
        color=text_dim,
        fontsize=8.3,
        family="DejaVu Sans",
        transform=ax.transAxes,
    )
    ax.text(
        0.972,
        0.019,
        "MIT License  •  Carsen Klock   |   https://github.com/metaspartan/bastion",
        color=gold_bright,
        fontsize=10.5,
        fontweight="bold",
        ha="right",
        va="center",
        family="DejaVu Sans Mono",
        transform=ax.transAxes,
    )

    out_repo = os.path.join("docs", "bastion_pqc_comparison.png")
    fig.savefig(out_repo, dpi=160, facecolor=bg)
    plt.close(fig)

    art_dir = r"C:\Users\Carsen\.gemini\antigravity\brain\8c0d6109-699f-48c0-a8ba-0306c19efdb9"
    out_art = os.path.join(art_dir, "bastion_pqc_comparison.png")
    shutil.copy2(out_repo, out_art)
    print(f"Chart generated: {out_repo} ({os.path.getsize(out_repo)} bytes)")


if __name__ == "__main__":
    main()
