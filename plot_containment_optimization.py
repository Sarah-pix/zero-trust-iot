import matplotlib.pyplot as plt

labels = [
    "Baseline\n(kubectl CLI Subprocess)",
    "Optimized\n(Persistent K8s Python API)",
    "Adaptive ZT MEC\n(JOWUA 2026 Ref.)",
]
values = [1178.68, 28.69, 38.0]
colors = ["#EF4444", "#10B981", "#6366F1"]

fig, ax = plt.subplots(figsize=(8.5, 4.6), dpi=200)
bars = ax.bar(labels, values, color=colors, width=0.52, edgecolor="#1F2937", linewidth=0.7)

for bar, val in zip(bars, values):
    ax.text(
        bar.get_x() + bar.get_width() / 2,
        val + 30,
        f"{val:.2f} ms",
        ha="center",
        va="bottom",
        fontsize=10,
        fontweight="bold",
        color="#111827",
    )

ax.set_ylabel("Containment Latency (ms)", fontsize=10.5, fontweight="bold")
ax.set_title(
    "K3s Containment Optimization: 41.1x Faster via Persistent Python API",
    fontsize=12,
    fontweight="bold",
    pad=12,
)
ax.set_ylim(0, 1380)
ax.grid(axis="y", linestyle=":", alpha=0.5)

plt.tight_layout()
plt.savefig("containment_optimization.png", dpi=200)
print("Saved containment_optimization.png")
