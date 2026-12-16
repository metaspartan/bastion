import os
import shutil
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np


def rounded_box(ax, x, y, w, h, fc, ec, lw=1.2, rad=0.18, zorder=1):
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle=f"round,pad=0.0,rounding_size={rad}",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
        zorder=zorder,
    )
    ax.add_patch(patch)
    return patch


def draw_panel(ax, x, y, w, h, number, title, subtitle, footer_stat, items, xmax):
    card_bg = "#191C21"
    border = "#2A2F38"
    gold = "#DFB64C"
    gold_hi = "#F5D982"
    gold_row = "#242015"
    gold_pill_bg = "#2C2514"
    steel = "#4A5463"
    steel_hi = "#626E80"
    red = "#C85050"
    red_hi = "#E36B6B"
    text_main = "#F3F5F8"
    text_sub = "#939BA8"
    text_dim = "#707885"

    rounded_box(ax, x, y, w, h, card_bg, border, lw=1.2, rad=0.22, zorder=2)
    ax.plot([x + 0.30, x + w - 0.30], [y + h, y + h], color=gold, lw=2.2, zorder=3)

    ax.text(
        x + 0.38,
        y + h - 0.45,
        number,
        color=gold,
        fontsize=10.5,
        fontweight="bold",
        family="DejaVu Sans Mono",
        zorder=4,
    )
    ax.text(
        x + 0.96,
        y + h - 0.45,
        title,
        color=text_main,
        fontsize=14.5,
        fontweight="bold",
        family="DejaVu Sans",
        zorder=4,
    )
    ax.text(
        x + 0.38,
        y + h - 0.80,
        subtitle,
        color=text_sub,
        fontsize=9.8,
        family="DejaVu Sans",
        zorder=4,
    )

    n = len(items)
    plot_y0 = y + 1.12
    plot_h = h - 2.20
    row_h = plot_h / n

    for idx, (name, val, size_str, status, kind) in enumerate(items):
        cy = plot_y0 + (n - 1 - idx + 0.5) * row_h

        if kind == "bastion":
            rounded_box(
                ax,
                x + 0.24,
                cy - row_h * 0.43,
                w - 0.48,
                row_h * 0.86,
                gold_row,
                "#57471F",
                lw=0.9,
                rad=0.12,
                zorder=3,
            )

        name_col = gold_hi if kind == "bastion" else (text_main if kind == "pq" else "#E28787")
        ax.text(
            x + 0.42,
            cy + row_h * 0.17,
            name,
            color=name_col,
            fontsize=11.0,
            fontweight="bold" if kind == "bastion" else "normal",
            ha="left",
            va="center",
            family="DejaVu Sans",
            zorder=5,
        )

        size_col = gold_hi if kind == "bastion" else (text_main if kind == "pq" else "#F09090")
        ax.text(
            x + w - 0.42,
            cy + row_h * 0.17,
            size_str,
            color=size_col,
            fontsize=11.5,
            fontweight="bold",
            ha="right",
            va="center",
            family="DejaVu Sans Mono",
            zorder=5,
        )

        bar_x = x + 0.42
        bar_max_w = w - 3.15
        bar_y = cy - row_h * 0.27
        bar_h = row_h * 0.23

        rounded_box(ax, bar_x, bar_y, bar_max_w, bar_h, "#22262E", "#22262E", lw=0, rad=0.06, zorder=4)

        frac = np.log10(max(val, 20)) / np.log10(xmax)
        frac = float(np.clip(frac, 0.06, 1.0))
        bw = max(bar_max_w * frac, 0.22)
        bc = gold if kind == "bastion" else (red if kind == "broken" else steel)
        bec = gold_hi if kind == "bastion" else (red_hi if kind == "broken" else steel_hi)
        rounded_box(ax, bar_x, bar_y, bw, bar_h, bc, bec, lw=0.7, rad=0.06, zorder=5)

        if kind == "bastion":
            st_col = gold_hi
        elif kind == "broken":
            st_col = "#E07575"
        else:
            st_col = text_dim

        ax.text(
            x + w - 0.42,
            bar_y + bar_h * 0.5,
            status,
            color=st_col,
            fontsize=8.3,
            fontweight="bold" if kind == "bastion" else "normal",
            ha="right",
            va="center",
            family="DejaVu Sans Mono",
            zorder=5,
        )

    rounded_box(ax, x + 0.34, y + 0.24, w - 0.68, 0.60, gold_pill_bg, "#6B5723", lw=1.0, rad=0.12, zorder=4)
    ax.text(
        x + w * 0.5,
        y + 0.54,
        footer_stat,
        color=gold_hi,
        fontsize=9.4,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
        zorder=5,
    )


def main():
    bg = "#111317"
    gold = "#DFB64C"
    gold_hi = "#F5D982"
    gold_bg = "#282214"
    border = "#2A2F38"
    text_main = "#F5F6F8"
    text_sub = "#98A0AD"
    text_dim = "#6E7683"

    W, H = 22.0, 12.6
    fig = plt.figure(figsize=(W, H), dpi=160, facecolor=bg)
    ax = fig.add_axes([0, 0, 1, 1], facecolor=bg)
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")

    ax.text(
        W * 0.032,
        H * 0.935,
        "BASTIONPQ-512  •  v18.0.0  •  POST-QUANTUM CRYPTOGRAPHY",
        color=gold,
        fontsize=11.0,
        fontweight="bold",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.032,
        H * 0.888,
        "Smaller Signatures. Compact Key Exchange. Solar Dyson Sphere Safe.",
        color=text_main,
        fontsize=24.0,
        fontweight="bold",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.032,
        H * 0.855,
        "Zero-Lattice Signatures  •  Zero Floating-Point  •  Zero SNARK/STARK Circuits  •  Non-Cyclotomic PrimeKEM (DFR = 0)",
        color=text_sub,
        fontsize=11.2,
        family="DejaVu Sans",
    )

    rounded_box(ax, W * 0.742, H * 0.870, W * 0.226, H * 0.068, gold_bg, gold, lw=1.6, rad=0.16, zorder=4)
    ax.text(
        W * 0.855,
        H * 0.916,
        "OPEN SOURCE  •  MIT LICENSE",
        color="#B8963A",
        fontsize=8.2,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
        zorder=5,
    )
    ax.text(
        W * 0.855,
        H * 0.890,
        "github.com/metaspartan/bastion",
        color=gold_hi,
        fontsize=11.8,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans Mono",
        zorder=5,
    )

    sig_items = [
        ("ECDSA / Ed25519", 64, "64 B", "SHOR BROKEN", "broken"),
        ("★ BastionMQ-Ultra", 368, "368 B", "DYSON SAFE", "bastion"),
        ("RSA-4096", 512, "512 B", "SHOR BROKEN", "broken"),
        ("★ BastionMQ-Tiny", 544, "544 B", "DYSON SAFE", "bastion"),
        ("Falcon-512 (Float)", 666, "666 B", "BELOW DYSON", "pq"),
        ("ML-DSA-44 (FIPS 204)", 2420, "2.42 KB", "BELOW DYSON", "pq"),
        ("ML-DSA-87 (FIPS 204)", 4627, "4.63 KB", "BELOW DYSON", "pq"),
        ("SLH-DSA-256s (FIPS 205)", 29792, "29.8 KB", "BELOW DYSON", "pq"),
    ]

    agg_items = [
        ("BLS12-381 Aggregate", 96, "96 B", "SHOR BROKEN", "broken"),
        ("★ BastionThresholdMQ", 544, "544 B", "0 STARK · SAFE", "bastion"),
        ("Lean ETH STARK (128b)", 85000, "~85 KB", "BELOW DYSON", "pq"),
        ("★ BastionBatchMQ", 304064, "304 KB", "NO DKG · SAFE", "bastion"),
        ("Falcon-512 (×1,000)", 666000, "666 KB", "BELOW DYSON", "pq"),
        ("ML-DSA-44 (×1,000)", 2420000, "2.42 MB", "BELOW DYSON", "pq"),
        ("SLH-DSA-128s (×1,000)", 7856000, "7.86 MB", "BELOW DYSON", "pq"),
    ]

    kem_items = [
        ("RSA-4096", 512, "512 B", "SHOR BROKEN", "broken"),
        ("ML-KEM-1024 (Ring)", 1568, "1.57 KB", "BELOW DYSON", "pq"),
        ("★ BastionPrimeKEM", 2819, "2.75 KB", "DFR=0 · SAFE", "bastion"),
        ("BIKE-L5 (NIST R4)", 5154, "5.15 KB", "BELOW DYSON", "pq"),
        ("HQC-256 (NIST R4)", 14421, "14.4 KB", "BELOW DYSON", "pq"),
        ("★ BastionBIKE-512", 18566, "18.6 KB", "0 LAT · SAFE", "bastion"),
        ("FrodoKEM-1344", 21632, "21.6 KB", "BELOW DYSON", "pq"),
    ]

    card_y = H * 0.120
    card_h = H * 0.705
    card_w = W * 0.298
    gap = W * 0.021
    x0 = W * 0.032

    draw_panel(
        ax,
        x0,
        card_y,
        card_w,
        card_h,
        "01",
        "Single Signature",
        "Log-scale size (smaller is better)",
        "1.8× smaller than Falcon-512  •  12.6× smaller than ML-DSA-87",
        sig_items,
        40000,
    )
    draw_panel(
        ax,
        x0 + card_w + gap,
        card_y,
        card_w,
        card_h,
        "02",
        "1,000 Signatures",
        "Block & validator aggregation (no STARKs)",
        "150× smaller than STARKs  •  4,448× smaller than ML-DSA-44",
        agg_items,
        12000000,
    )
    draw_panel(
        ax,
        x0 + 2 * (card_w + gap),
        card_y,
        card_w,
        card_h,
        "03",
        "KEM Ciphertext",
        "Post-quantum key exchange (smaller is better)",
        "292b paranoid Q (+53b Dyson)  •  34× smaller than TriKEM",
        kem_items,
        30000,
    )

    legend_y = H * 0.082
    legend_items = [
        (W * 0.11, gold, "BastionPQ-512  •  Survives 10,000-Yr Solar Dyson Sphere (≥ 256b Quantum vs 2^238.72 Limit)"),
        (W * 0.60, "#596475", "NIST PQ  •  Below Dyson Bound"),
        (W * 0.80, "#C85050", "Non-PQ  •  Broken by Shor"),
    ]
    for lx, lc, ltxt in legend_items:
        rounded_box(ax, lx, legend_y - 0.08, 0.18, 0.16, lc, lc, lw=0, rad=0.04, zorder=4)
        ax.text(
            lx + 0.30,
            legend_y,
            ltxt,
            color=text_sub,
            fontsize=9.6,
            ha="left",
            va="center",
            family="DejaVu Sans",
        )

    ax.plot([W * 0.032, W * 0.968], [H * 0.052, H * 0.052], color=border, lw=0.9)
    ax.text(
        W * 0.032,
        H * 0.027,
        "Zero external Rust crypto dependencies  •  13 Lean 4.36 modules (0 sorry)  •  Dyson bound applies to generic quantum search (experimental prototype)",
        color=text_dim,
        fontsize=8.8,
        ha="left",
        va="center",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.968,
        H * 0.027,
        "MIT License  •  Carsen Klock   |   github.com/metaspartan/bastion",
        color=gold_hi,
        fontsize=10.2,
        fontweight="bold",
        ha="right",
        va="center",
        family="DejaVu Sans Mono",
    )

    out_repo = os.path.join("docs", "bastion_pqc_comparison.png")
    fig.savefig(out_repo, dpi=160, facecolor=bg)
    plt.close(fig)

    art_dir = r"C:\Users\Carsen\.gemini\antigravity\brain\8c0d6109-699f-48c0-a8ba-0306c19efdb9"
    shutil.copy2(out_repo, os.path.join(art_dir, "bastion_pqc_comparison.png"))
    print(f"Modern 1:1 chart generated: {out_repo} ({os.path.getsize(out_repo)} bytes)")


if __name__ == "__main__":
    main()
