import matplotlib.pyplot as plt
import numpy as np

labels = [
    "Your Project: zero-trust-iot\n(In-process HMAC + Nonce + Freshness)",
    "Continuous Identity Assurance\n(Emerald DTS 2026, midpoint)",
    "Private 5G Admission Control\n(IJESAT, O-RAN rApp)",
    "Adaptive Zero-Trust MEC\n(JOWUA 2026, end-to-end)",
    "Static Zero-Trust Baseline\n(JOWUA 2026, end-to-end)",
    "Legacy RBAC Baseline\n(JOWUA 2026, end-to-end)",
]

values_ms = [0.0112, 0.162, 12.0, 38.0, 64.0, 81.0]
colors = ["#10B981", "#3B82F6", "#6366F1", "#8B5CF6", "#F59E0B", "#EF4444"]

fig, ax = plt.subplots(figsize=(10, 5.2), dpi=200)
y_pos = np.arange(len(labels))

bars = ax.barh(y_pos, values_ms, color=colors, height=0.58, edgecolor="#1F2937", linewidth=0.6)

ax.set_xscale("log")
ax.set_xlim(0.005, 180)
ax.set_yticks(y_pos)
ax.set_yticklabels(labels, fontsize=9.5)
ax.invert_yaxis()  # Fastest at the top

# Highlight 1 ms Private 5G URLLC target line
ax.axvline(1.0, color="#DC2626", linestyle="--", linewidth=1.3, label="Private 5G URLLC 1 ms Target")

# Add exact value labels
for bar, val in zip(bars, values_ms):
    ax.text(
        val * 1.18,
        bar.get_y() + bar.get_height() / 2,
        f"{val:g} ms",
        va="center",
        ha="left",
        fontsize=9,
        fontweight="bold",
        color="#111827",
    )

ax.set_xlabel("Latency (ms) — Logarithmic Scale", fontsize=10.5, fontweight="bold")
ax.set_title(
    "Latency Comparison: zero-trust-iot vs. Zero Trust & Private 5G Literature",
    fontsize=12.5,
    fontweight="bold",
    pad=12,
)
ax.grid(axis="x", which="both", linestyle=":", alpha=0.5)
ax.legend(loc="lower right", frameon=True)

plt.tight_layout()
plt.savefig("latency_comparison.png", dpi=200)
print("Saved latency_comparison.png")
