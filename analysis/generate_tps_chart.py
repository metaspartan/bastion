import os
import shutil
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


def rounded_box(ax, x, y, w, h, fc, ec, lw=1.2, rad=0.14, zorder=1):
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


def main():
    bg = "#111317"
    card_bg = "#191C22"
    card_gold_bg = "#1E1B13"
    border = "#2A2F38"
    gold = "#E0B74B"
    gold_hi = "#F6DC87"
    gold_border = "#6E5922"
    gold_pill = "#2B2413"
    steel = "#4A5A72"
    steel_hi = "#667A98"
    text_main = "#F5F7FA"
    text_sub = "#97A0AE"
    text_dim = "#6F7886"

    W, H = 19.2, 10.8
    fig = plt.figure(figsize=(W, H), dpi=160, facecolor=bg)
    ax = fig.add_axes([0, 0, 1, 1], facecolor=bg)
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")

    ax.text(
        W * 0.50,
        H * 0.946,
        "BASTIONPQ-512  •  POST-QUANTUM BLOCKCHAIN THROUGHPUT",
        color=gold,
        fontsize=11.0,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.50,
        H * 0.896,
        "Post-Quantum Blockchain TPS Ceiling",
        color=text_main,
        fontsize=31.0,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.50,
        H * 0.848,
        "Simple transfers on Anza Agave's ~85 MB/s block-propagation budget  •  Zero Lattices  •  Zero Floats  •  Zero STARKs",
        color=text_sub,
        fontsize=12.2,
        ha="center",
        va="center",
        family="DejaVu Sans",
    )

    ax.text(
        W * 0.312,
        H * 0.798,
        "THEORETICAL TPS CEILING WITH SIMPLE TRANSFERS",
        color=text_sub,
        fontsize=9.6,
        fontweight="bold",
        ha="left",
        va="center",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.940,
        H * 0.798,
        "10,000-YR DYSON SPHERE",
        color=gold,
        fontsize=9.6,
        fontweight="bold",
        ha="right",
        va="center",
        family="DejaVu Sans",
    )

    rows = [
        ("★ BastionBatchMQ-Ultra", "0.47 KB / transfer  (304 B sig, shared block salt)", 175, "175k TPS", "8.3× ML-DSA", "DYSON SAFE", True),
        ("★ BastionMQ-512-Ultra", "0.57 KB / transfer  (368 B sig, 64 B PK ref)", 146, "146k TPS", "7.0× ML-DSA", "DYSON SAFE", True),
        ("★ BastionMQ-512-Tiny", "0.74 KB / transfer  (544 B sig, 64 B PK ref)", 112, "112k TPS", "5.3× ML-DSA", "DYSON SAFE", True),
        ("Falcon-512 (FN-DSA)", "1.71 KB / transfer  (666 B sig + 897 B PK, float risk)", 49, "49k TPS", "Cat 1 only", "BELOW DYSON", False),
        ("ML-DSA-44 (Anza Agave)", "3.90 KB / transfer  (Anza measured baseline)", 21, "21k TPS", "Baseline", "BELOW DYSON", False),
        ("SLH-DSA-128s (Anza Agave)", "8.00 KB / transfer  (Anza measured baseline)", 11, "11k TPS", "Baseline", "BELOW DYSON", False),
    ]

    max_tps = 175.0
    card_x = W * 0.055
    card_w = W * 0.890
    top_y = H * 0.774
    card_h = H * 0.094
    gap = H * 0.015

    ax.text(
        W * 0.55,
        H * 0.47,
        "BASTION",
        color="#FFFFFF",
        alpha=0.025,
        fontsize=112,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
        zorder=1,
    )

    for idx, (name, sub, tps, tps_lbl, mult_lbl, badge, is_bastion) in enumerate(rows):
        cy = top_y - (idx + 1) * card_h - idx * gap
        fc = card_gold_bg if is_bastion else card_bg
        ec = gold_border if is_bastion else border
        lw = 1.4 if is_bastion else 1.1

        rounded_box(ax, card_x, cy, card_w, card_h, fc, ec, lw=lw, rad=0.18, zorder=2)

        ax.text(
            card_x + 0.36,
            cy + card_h * 0.64,
            name,
            color=gold_hi if is_bastion else text_main,
            fontsize=15.0,
            fontweight="bold",
            ha="left",
            va="center",
            family="DejaVu Sans",
            zorder=4,
        )
        ax.text(
            card_x + 0.36,
            cy + card_h * 0.31,
            sub,
            color="#C4B68A" if is_bastion else text_sub,
            fontsize=9.6,
            ha="left",
            va="center",
            family="DejaVu Sans",
            zorder=4,
        )

        div_x = W * 0.300
        ax.plot([div_x, div_x], [cy + 0.19, cy + card_h - 0.19], color=gold_border if is_bastion else border, lw=1.0, zorder=3)

        bar_x = W * 0.315
        bar_max_w = W * 0.405
        bar_h = 0.48
        bar_y = cy + (card_h - bar_h) * 0.5
        bw = max(bar_max_w * (tps / max_tps), 0.45)

        bc = gold if is_bastion else steel
        bec = gold_hi if is_bastion else steel_hi
        rounded_box(ax, bar_x, bar_y, bw, bar_h, bc, bec, lw=0.9, rad=0.10, zorder=4)

        tps_x = bar_x + bw + 0.28
        ax.text(
            tps_x,
            cy + card_h * 0.54,
            tps_lbl,
            color=gold_hi if is_bastion else text_main,
            fontsize=18.0,
            fontweight="bold",
            ha="left",
            va="center",
            family="DejaVu Sans",
            zorder=5,
        )
        ax.text(
            tps_x,
            cy + card_h * 0.25,
            mult_lbl,
            color=gold if is_bastion else text_dim,
            fontsize=9.0,
            fontweight="bold" if is_bastion else "normal",
            ha="left",
            va="center",
            family="DejaVu Sans Mono",
            zorder=5,
        )

        badge_w = 1.86
        badge_h = 0.36
        badge_x = card_x + card_w - badge_w - 0.34
        badge_y = cy + (card_h - badge_h) * 0.5
        bfc = gold_pill if is_bastion else "#20242C"
        bec_b = gold if is_bastion else "#363D4A"
        btc = gold_hi if is_bastion else text_dim
        rounded_box(ax, badge_x, badge_y, badge_w, badge_h, bfc, bec_b, lw=1.0, rad=0.10, zorder=4)
        ax.text(
            badge_x + badge_w * 0.5,
            badge_y + badge_h * 0.5,
            badge,
            color=btc,
            fontsize=8.6,
            fontweight="bold",
            ha="center",
            va="center",
            family="DejaVu Sans Mono",
            zorder=5,
        )

    ax.text(
        W * 0.50,
        H * 0.104,
        "Bandwidth-modeled simple transfers (150 B tx header, cached validator/account PKs for Bastion)  •  Plus BastionThresholdMQ folds 1,000 validator attestations into ONE 544 B signature.",
        color=text_sub,
        fontsize=10.3,
        ha="center",
        va="center",
        family="DejaVu Sans",
    )
    ax.text(
        W * 0.50,
        H * 0.068,
        "Smaller signature, higher TPS ceiling. 10,000-Year Solar Dyson Sphere Safe.",
        color=text_main,
        fontsize=15.0,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans",
    )

    pill_w = 5.20
    pill_h = 0.42
    rounded_box(ax, (W - pill_w) * 0.5, 0.15, pill_w, pill_h, gold_pill, gold, lw=1.3, rad=0.14, zorder=4)
    ax.text(
        W * 0.50,
        0.15 + pill_h * 0.5,
        "github.com/metaspartan/bastion",
        color=gold_hi,
        fontsize=11.5,
        fontweight="bold",
        ha="center",
        va="center",
        family="DejaVu Sans Mono",
        zorder=5,
    )

    out_repo = os.path.join("docs", "bastion_blockchain_tps.png")
    fig.savefig(out_repo, dpi=160, facecolor=bg)
    plt.close(fig)

    art_dir = r"C:\Users\Carsen\.gemini\antigravity\brain\8c0d6109-699f-48c0-a8ba-0306c19efdb9"
    shutil.copy2(out_repo, os.path.join(art_dir, "bastion_blockchain_tps.png"))
    print(f"Polished TPS chart generated: {out_repo} ({os.path.getsize(out_repo)} bytes)")


if __name__ == "__main__":
    main()
