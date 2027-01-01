"""Tests for matplotlib result plotting in MITRESaw."""

import csv
import os

import pytest
from PIL import Image

from src.plot_results import _summarize_rows, plot_results, plot_results_from_csv


def _sample_rows():
    return [
        {
            "group_sw_id": "G0016",
            "group_sw_name": "APT29",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution",
        },
        {
            "group_sw_id": "G0049",
            "group_sw_name": "OilRig",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution",
        },
        {
            "group_sw_id": "G0049",
            "group_sw_name": "OilRig",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "Defense Evasion, Persistence",
        },
    ]


def test_summarize_multi_group_ranks_by_group_count():
    ranking, x_label, tactic_counts = _summarize_rows(_sample_rows())
    assert x_label == "Threat Groups / Software"
    assert ranking[0] == ("T1059.001 — PowerShell", 2)
    assert ranking[1] == ("T1078 — Valid Accounts", 1)
    assert tactic_counts == [
        ("Defense Evasion", 1),
        ("Execution", 1),
        ("Persistence", 1),
    ]


def test_summarize_single_group_ranks_by_procedure_count():
    rows = [
        {
            "group_sw_id": "G0016",
            "group_sw_name": "APT29",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution",
        },
        {
            "group_sw_id": "G0016",
            "group_sw_name": "APT29",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution",
        },
        {
            "group_sw_id": "G0016",
            "group_sw_name": "APT29",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "Persistence",
        },
    ]
    ranking, x_label, _ = _summarize_rows(rows)
    assert x_label == "Procedure Count"
    assert ranking[0] == ("T1059.001 — PowerShell", 2)
    assert ranking[1] == ("T1078 — Valid Accounts", 1)


def test_plot_results_writes_valid_png(tmp_path):
    out = tmp_path / "charts" / "summary.png"
    result = plot_results(_sample_rows(), str(out), title="Test Summary")
    assert result == str(out)
    assert out.exists() and out.stat().st_size > 0
    with Image.open(out) as img:
        assert img.format == "PNG"
        assert img.width > 400 and img.height > 200


def test_plot_results_empty_and_no_tactics(tmp_path):
    empty_out = tmp_path / "empty.png"
    assert plot_results([], str(empty_out)) is None
    assert not empty_out.exists()

    no_tech_out = tmp_path / "no_tech.png"
    assert plot_results([{"group_sw_name": "APT29", "technique_id": ""}], str(no_tech_out)) is None
    assert not no_tech_out.exists()

    single_panel_out = tmp_path / "single.png"
    rows = [{"group_sw_name": "APT29", "technique_id": "T1059", "tactic": ""}]
    assert plot_results(rows, str(single_panel_out)) == str(single_panel_out)
    assert single_panel_out.exists()


def test_plot_results_from_csv_default_path_and_missing(tmp_path):
    csv_path = tmp_path / "ThreatActors_Techniques.csv"
    fieldnames = ["group_sw_id", "group_sw_name", "technique_id", "technique_name", "tactic"]
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(_sample_rows())

    result = plot_results_from_csv(str(csv_path))
    expected = str(tmp_path / "mitresaw_results.png")
    assert result == expected
    assert os.path.exists(expected)

    with pytest.raises(FileNotFoundError):
        plot_results_from_csv(str(tmp_path / "missing.csv"))
