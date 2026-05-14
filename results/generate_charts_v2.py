"""experiment_v2 결과 시각화 — N=10,50,100"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

from matplotlib import font_manager
font_manager.fontManager.addfont("/usr/share/fonts/truetype/nanum/NanumGothic.ttf")
plt.rcParams.update({
    "font.family": "NanumGothic",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.35,
    "grid.linestyle": "--",
})

OUT   = "/mnt/c/Obsidian/Vault/5. AI Security/experiment_v2/results"
CA    = "#e74c3c"   # Arch A red
CB    = "#2ecc71"   # Arch B green
GRAY  = "#95a5a6"
HATCH = "////"      # invalid region marker

N_ALL   = [10, 50, 100]
N_VALID = [10, 50]   # N=100 Arch B excluded

# Per-repeat raw data (for jitter / error bars)
raw = {
    ("A", 10):  {"p50": [53.84, 56.98, 72.58], "p95": [151.74, 191.99, 272.28], "p99": [178.86, 235.17, 331.31]},
    ("B", 10):  {"p50": [44.09, 52.67, 67.07], "p95": [67.07,  75.03,  94.26],  "p99": [76.78,  84.95,  108.93]},
    ("A", 50):  {"p50": [614.44, 714.68, 713.52], "p95": [866.53, 1005.77, 998.66], "p99": [996.06, 1148.99, 1131.25]},
    ("B", 50):  {"p50": [178.69, 196.49, 195.60], "p95": [271.66, 368.61,  377.34],  "p99": [362.44, 522.25,  484.24]},
    ("A", 100): {"p50": [1517.35, 1299.32, 1326.26], "p95": [2252.80, 1691.50, 1716.87], "p99": [2479.90, 1954.03, 1928.41]},
}

def mean(lst): return sum(lst) / len(lst)
def err(lst):  return (max(lst) - min(lst)) / 2

# ── 그림 1: P95 vs N (선 그래프, 오차 범위 포함) ──────────────────────────
fig, ax = plt.subplots(figsize=(8, 5))

a_p95_mean = [mean(raw[("A", n)]["p95"]) for n in N_ALL]
a_p95_err  = [err (raw[("A", n)]["p95"]) for n in N_ALL]
b_p95_mean = [mean(raw[("B", n)]["p95"]) for n in N_VALID]
b_p95_err  = [err (raw[("B", n)]["p95"]) for n in N_VALID]

ax.errorbar(N_ALL, a_p95_mean, yerr=a_p95_err, fmt="o-",
            color=CA, lw=2.2, ms=8, capsize=5, label="Architecture A (중앙집중형)")
ax.errorbar(N_VALID, b_p95_mean, yerr=b_p95_err, fmt="s-",
            color=CB, lw=2.2, ms=8, capsize=5, label="Architecture B (엔드포인트 SLM, 유효)")

# N=100 Arch B — invalid marker
ax.scatter([100], [878.7], marker="x", color=CB, s=120, zorder=5,
           label="Arch B N=100 (컨테이너 실패 — 제외)")
ax.axvspan(75, 110, alpha=0.07, color=CB, hatch=HATCH, label="_nolegend_")
ax.text(100, 1200, "단일 호스트\n한계 초과", ha="center", fontsize=9, color=CB, alpha=0.8)

for xi, yi in zip(N_ALL, a_p95_mean):
    ax.annotate(f"{yi:.0f}ms", (xi, yi), xytext=(0, 10),
                textcoords="offset points", ha="center", fontsize=9, color=CA)
for xi, yi in zip(N_VALID, b_p95_mean):
    ax.annotate(f"{yi:.0f}ms", (xi, yi), xytext=(0, -18),
                textcoords="offset points", ha="center", fontsize=9, color=CB)

ax.set_xlabel("동시 사용자 수 (N)", fontsize=12)
ax.set_ylabel("P95 지연 시간 (ms)", fontsize=12)
ax.set_title("그림 1. 동시 사용자 수 증가에 따른 P95 지연 시간 비교 (RQ1)",
             fontsize=12, fontweight="bold")
ax.set_xticks(N_ALL)
ax.legend(fontsize=9)
fig.tight_layout()
fig.savefig(f"{OUT}/fig1_p95_vs_n.png", dpi=150, bbox_inches="tight")
plt.close()
print("fig1 saved")

# ── 그림 2: P95 배율 막대 (N=10 기준) ─────────────────────────────────────
fig, ax = plt.subplots(figsize=(7, 4.5))

base_a = mean(raw[("A", 10)]["p95"])
base_b = mean(raw[("B", 10)]["p95"])
ratios_a = [mean(raw[("A", n)]["p95"]) / base_a for n in N_ALL]
ratios_b = [mean(raw[("B", n)]["p95"]) / base_b for n in N_VALID]

x = np.arange(len(N_ALL))
w = 0.35
bars_a = ax.bar(x - w/2, ratios_a, w, color=CA, alpha=0.85, label="Architecture A")

# Only plot valid B bars
bars_b = ax.bar(x[:len(N_VALID)] + w/2, ratios_b, w, color=CB, alpha=0.85, label="Architecture B (유효)")
# Mark N=100 B as invalid
ax.bar([x[2] + w/2], [0.3], w, color=CB, alpha=0.2, hatch=HATCH, label="Arch B N=100 (무효)")

for bar, val in zip(bars_a, ratios_a):
    ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.05,
            f"{val:.2f}×", ha="center", va="bottom", fontsize=10, color=CA, fontweight="bold")
for bar, val in zip(bars_b, ratios_b):
    ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.05,
            f"{val:.2f}×", ha="center", va="bottom", fontsize=10, color=CB, fontweight="bold")

ax.axhline(1.0, color=GRAY, lw=1.2, linestyle="--")
ax.set_xticks(x)
ax.set_xticklabels([f"N={n}" for n in N_ALL], fontsize=11)
ax.set_ylabel("P95 레이턴시 증가 배율 (N=10 기준)", fontsize=11)
ax.set_title("그림 2. P95 레이턴시 확장 배율 비교 (N=10 = 1.00×)", fontsize=12, fontweight="bold")
ax.legend(fontsize=9)
ax.set_ylim(0, 11)
fig.tight_layout()
fig.savefig(f"{OUT}/fig2_scaling_ratio.png", dpi=150, bbox_inches="tight")
plt.close()
print("fig2 saved")

# ── 그림 3: 분포 요약 박스 (P50 ~ P95 박스, P99 수염) ─────────────────────
fig, ax = plt.subplots(figsize=(10, 5))

x_pos = {"A10": 0, "B10": 0.6, "A50": 2.0, "B50": 2.6, "A100": 4.0}
labels = {"A10": "A\nN=10", "B10": "B\nN=10", "A50": "A\nN=50", "B50": "B\nN=50", "A100": "A\nN=100"}
colors = {"A10": CA, "B10": CB, "A50": CA, "B50": CB, "A100": CA}

plot_data = {
    "A10":  {"p50": mean(raw[("A",10)]["p50"]),  "p95": mean(raw[("A",10)]["p95"]),  "p99": mean(raw[("A",10)]["p99"])},
    "B10":  {"p50": mean(raw[("B",10)]["p50"]),  "p95": mean(raw[("B",10)]["p95"]),  "p99": mean(raw[("B",10)]["p99"])},
    "A50":  {"p50": mean(raw[("A",50)]["p50"]),  "p95": mean(raw[("A",50)]["p95"]),  "p99": mean(raw[("A",50)]["p99"])},
    "B50":  {"p50": mean(raw[("B",50)]["p50"]),  "p95": mean(raw[("B",50)]["p95"]),  "p99": mean(raw[("B",50)]["p99"])},
    "A100": {"p50": mean(raw[("A",100)]["p50"]), "p95": mean(raw[("A",100)]["p95"]), "p99": mean(raw[("A",100)]["p99"])},
}

for key, xp in x_pos.items():
    d = plot_data[key]; c = colors[key]
    ax.plot([xp, xp], [d["p50"], d["p99"]], color=c, lw=1.5)
    ax.plot([xp-0.2, xp+0.2], [d["p50"], d["p50"]], color=c, lw=2)
    ax.plot([xp-0.2, xp+0.2], [d["p99"], d["p99"]], color=c, lw=2)
    rect = plt.Rectangle((xp-0.22, d["p50"]), 0.44, d["p95"]-d["p50"], color=c, alpha=0.4)
    ax.add_patch(rect)
    ax.text(xp, d["p99"] + 30, f"P99\n{d['p99']:.0f}", ha="center", fontsize=7, color=c)

ax.set_xticks(list(x_pos.values()))
ax.set_xticklabels([labels[k] for k in x_pos], fontsize=10)
ax.set_ylabel("지연 시간 (ms)", fontsize=11)
ax.set_title("그림 3. 아키텍처별 지연 시간 분포\n(박스: P50–P95, 수염: P99)\n* Arch B N=100 제외 (컨테이너 실패)",
             fontsize=11, fontweight="bold")

patch_a = mpatches.Patch(color=CA, alpha=0.6, label="Architecture A (중앙집중형)")
patch_b = mpatches.Patch(color=CB, alpha=0.6, label="Architecture B (엔드포인트 SLM)")
ax.legend(handles=[patch_a, patch_b], fontsize=10)
ax.set_xlim(-0.4, 4.8)
fig.tight_layout()
fig.savefig(f"{OUT}/fig3_distribution.png", dpi=150, bbox_inches="tight")
plt.close()
print("fig3 saved")

# ── 그림 4: Arch A vs B 절대 P95 비교 막대 (유효 N만) ─────────────────────
fig, ax = plt.subplots(figsize=(8, 5))

n_plot = [10, 50]
a_vals = [mean(raw[("A", n)]["p95"]) for n in n_plot]
b_vals = [mean(raw[("B", n)]["p95"]) for n in n_plot]
a_errs = [err(raw[("A", n)]["p95"]) for n in n_plot]
b_errs = [err(raw[("B", n)]["p95"]) for n in n_plot]

x = np.arange(len(n_plot))
w = 0.35
ax.bar(x - w/2, a_vals, w, color=CA, alpha=0.85, yerr=a_errs, capsize=5, label="Architecture A")
ax.bar(x + w/2, b_vals, w, color=CB, alpha=0.85, yerr=b_errs, capsize=5, label="Architecture B")

for xi, av, bv in zip(x, a_vals, b_vals):
    ratio = av / bv
    ax.text(xi, max(av, bv) + 50, f"A/B = {ratio:.2f}×", ha="center", fontsize=10, fontweight="bold")
    ax.text(xi - w/2, av + 10, f"{av:.0f}", ha="center", fontsize=9, color=CA)
    ax.text(xi + w/2, bv + 10, f"{bv:.0f}", ha="center", fontsize=9, color=CB)

ax.set_xticks(x)
ax.set_xticklabels([f"N={n}" for n in n_plot], fontsize=12)
ax.set_ylabel("P95 지연 시간 (ms)", fontsize=11)
ax.set_title("그림 4. 아키텍처별 P95 지연 시간 절대 비교 (유효 N 기준)\n오차 범위: 3회 반복 min–max",
             fontsize=11, fontweight="bold")
ax.legend(fontsize=10)
fig.tight_layout()
fig.savefig(f"{OUT}/fig4_p95_absolute.png", dpi=150, bbox_inches="tight")
plt.close()
print("fig4 saved")

print("\n모든 차트 생성 완료.")
