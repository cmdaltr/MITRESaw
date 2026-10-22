"""Commands: the attribution label isn't one, and ATT&CK's own misspellings are corrected."""
import json

from src.extract import extract_indicators

TECHNIQUE = ("Adversaries may inject via the APC queue, created with native Windows API calls such as "
             "<code>OpenThread</code>. At this point <code>QueueUserAPC</code> can be used to invoke a "
             "function (such as <code>LoadLibrayA</code> pointing to a malicious DLL).")


def _cmd(procedure):
    row = "||".join(["G0099", "APT-C-36", "T1055.004", "Asynchronous Procedure Call", procedure, "-", "-",
                     TECHNIQUE, "Monitor API calls such as `SuspendThread`."])
    found, _ = extract_indicators(row, [], [], [], {}, False, quiet=True)
    return [c.lower() for c in json.loads(found[0].split("||")[-1]).get("cmd", [])]


def test_the_attribution_label_is_not_a_command():
    cmd = _cmd("[Software: HeartCrypt] [HeartCrypt](https://attack.mitre.org/software/S9018) has the ability "
               "to use `NtQueueApcThread` as an alternate method for process injection.")
    assert "ntqueueapcthread" in cmd
    assert not any("software:" in c or "]" in c for c in cmd)


def test_technique_commands_kept_with_attack_typos_corrected():
    cmd = _cmd("[Software: TURNEDUP] [TURNEDUP](https://attack.mitre.org/software/S0199) injects into the APC queue.")
    assert {"openthread", "queueuserapc", "loadlibrarya"} <= set(cmd)
    assert "loadlibraya" not in cmd
