"""Generate matplotlib summary charts from MITRESaw result rows or CSV output."""

import csv
import os
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Optional, Set, Tuple


def _summarize_rows(
    rows: List[Dict[str, object]],
) -> Tuple[List[Tuple[str, int]], str, List[Tuple[str, int]]]:
    """Return (top_techniques, x_label, tactic_counts) derived from result rows."""
    technique_groups: Dict[str, Set[str]] = defaultdict(set)
    technique_rows: Counter = Counter()
    technique_labels: Dict[str, str] = {}
    all_groups: Set[str] = set()
    tactic_techniques: Dict[str, Set[str]] = defaultdict(set)

    for row in rows:
        tech_id = str(row.get("technique_id") or "").strip()
        if not tech_id:
            continue
        tech_name = str(row.get("technique_name") or "").strip()
        if tech_name and tech_id not in technique_labels:
            technique_labels[tech_id] = f"{tech_id} — {tech_name}"
        elif tech_id not in technique_labels:
            technique_labels[tech_id] = tech_id

        group = str(row.get("group_sw_name") or row.get("group_sw_id") or "").strip()
        if group:
            all_groups.add(group)
            technique_groups[tech_id].add(group)
        technique_rows[tech_id] += 1

        raw_tactics = str(row.get("tactic") or "")
        for tactic in raw_tactics.split(","):
            tactic_name = tactic.strip()
            if tactic_name:
                tactic_techniques[tactic_name].add(tech_id)

    if len(all_groups) > 1:
        ranking = sorted(
            ((technique_labels[tid], len(groups)) for tid, groups in technique_groups.items()),
            key=lambda item: (-item[1], item[0]),
        )
        x_label = "Threat Groups / Software"
    else:
        ranking = sorted(
            ((technique_labels[tid], count) for tid, count in technique_rows.items()),
            key=lambda item: (-item[1], item[0]),
        )
        x_label = "Procedure Count"

    tactic_counts = sorted(
        ((tactic, len(tids)) for tactic, tids in tactic_techniques.items()),
        key=lambda item: (-item[1], item[0]),
    )
    return ranking, x_label, tactic_counts


def plot_results(
    rows: Iterable[Dict[str, object]],
    output_path: str,
    *,
    title: Optional[str] = None,
    top_n: int = 15,
) -> Optional[str]:
    """Save a two-panel matplotlib summary chart of MITRESaw results.

    Args:
        rows: Result row dicts (matching ThreatActors_Techniques.csv schema).
        output_path: Destination PNG path.
        title: Optional figure title.
        top_n: Maximum number of techniques to show in the left panel.

    Returns:
        The output_path written, or None if there were no plottable rows.
    """
    row_list = list(rows)
    if not row_list:
        return None

    ranking, x_label, tactic_counts = _summarize_rows(row_list)
    if not ranking:
        return None

    top_techniques = ranking[: max(1, top_n)]

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.ticker as ticker

    panels = 2 if tactic_counts else 1
    fig_height = max(4.5, 0.42 * max(len(top_techniques), len(tactic_counts), 4))
    fig, axes = plt.subplots(1, panels, figsize=(7.5 * panels, fig_height))
    if panels == 1:
        axes = [axes]

    def _draw_barh(ax, items: List[Tuple[str, int]], panel_title: str, xlabel: str, color: str):
        labels = [label for label, _ in reversed(items)]
        values = [val for _, val in reversed(items)]
        bars = ax.barh(labels, values, color=color, height=0.62, edgecolor="white", linewidth=0.8)
        max_val = max(values) if values else 1
        offset = max(0.08, max_val * 0.02)
        for bar, val in zip(bars, values):
            ax.text(
                bar.get_width() + offset,
                bar.get_y() + bar.get_height() / 2,
                str(val),
                va="center",
                ha="left",
                fontsize=9,
                color="#1f2937",
            )
        ax.set_xlim(0, max_val * 1.15)
        ax.xaxis.set_major_locator(ticker.MaxNLocator(integer=True))
        ax.set_xlabel(xlabel, fontsize=10, labelpad=6)
        ax.set_title(panel_title, fontsize=12, fontweight="bold", pad=10)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_visible(False)
        ax.tick_params(axis="y", length=0, labelsize=9)
        ax.tick_params(axis="x", labelsize=9)
        ax.grid(axis="x", linestyle="--", alpha=0.3)

    _draw_barh(
        axes[0],
        top_techniques,
        f"Top {len(top_techniques)} Techniques",
        x_label,
        "#2563eb",
    )
    if tactic_counts:
        _draw_barh(
            axes[1],
            tactic_counts,
            "Techniques by Tactic",
            "Unique Techniques",
            "#0f766e",
        )

    fig.suptitle(title or "MITRESaw Results Summary", fontsize=14, fontweight="bold", y=1.01)
    fig.tight_layout()

    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    try:
        fig.savefig(output_path, dpi=200, bbox_inches="tight", facecolor="white")
    finally:
        plt.close(fig)
    return output_path


def plot_results_from_csv(
    csv_path: str,
    output_path: Optional[str] = None,
    *,
    title: Optional[str] = None,
    top_n: int = 15,
) -> Optional[str]:
    """Read a MITRESaw CSV file and save a matplotlib summary chart."""
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Results CSV not found: {csv_path}")
    if output_path is None:
        output_path = os.path.join(os.path.dirname(os.path.abspath(csv_path)), "mitresaw_results.png")
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    return plot_results(rows, output_path, title=title, top_n=top_n)
