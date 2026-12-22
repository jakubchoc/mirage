"""Standard identifiers for what the detector observed — MIRAGE's small, curated
mirror of ARTEX's embedded knowledge pack.

Where the red sibling cites stable IDs so a finding is legible to any analyst,
MIRAGE cites them so a verdict and its evidence package speak the shared language
of a SOC, a CERT or a court filing: MITRE ATT&CK for the adversary behaviour, and
CWE for the weakness a payload targets.

Deliberately small. It covers exactly the detector's own vocabulary — the recon
mode and each injection payload class — not a copy of catalogues we do not use.
Each reference is a canonical id, its name and a stable URL: enough to look it up,
nothing we would have to keep in sync with an upstream dump. The classification is
interpretation, not fact — it rides in the inference layer of the evidence
package, never among the observed facts.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Reference:
    scheme: str   # "ATT&CK" | "CWE"
    id: str
    name: str
    url: str

    @property
    def label(self) -> str:
        """A compact label: the id already carries the scheme for CWE (CWE-89), so
        only prepend it where it adds information (ATT&CK T1190)."""
        return self.id if self.id.startswith(self.scheme) else f"{self.scheme} {self.id}"


_T1595 = Reference("ATT&CK", "T1595", "Active Scanning",
                   "https://attack.mitre.org/techniques/T1595/")
_T1595_003 = Reference("ATT&CK", "T1595.003", "Active Scanning: Wordlist Scanning",
                       "https://attack.mitre.org/techniques/T1595/003/")
_T1190 = Reference("ATT&CK", "T1190", "Exploit Public-Facing Application",
                   "https://attack.mitre.org/techniques/T1190/")


def _cwe(number: int, name: str) -> Reference:
    return Reference("CWE", f"CWE-{number}", name,
                     f"https://cwe.mitre.org/data/definitions/{number}.html")


# The recon mode — blind enumeration of paths — is active scanning, wordlist-driven.
_RECON = (_T1595_003, _T1595)

# Each injection class names the weakness it targets (CWE) and the adversary
# technique it belongs to (ATT&CK T1190, exploiting a public-facing application).
_BY_CLASS: dict[str, tuple[Reference, ...]] = {
    "SQLi": (_cwe(89, "Improper Neutralization of Special Elements used in an SQL Command"), _T1190),
    "XSS": (_cwe(79, "Improper Neutralization of Input During Web Page Generation"), _T1190),
    "path-traversal": (_cwe(22, "Improper Limitation of a Pathname to a Restricted Directory"), _T1190),
    "command-injection": (_cwe(78, "Improper Neutralization of Special Elements used in an OS Command"), _T1190),
    "log4shell": (_cwe(917, "Improper Neutralization of Special Elements used in an Expression Language Statement"), _T1190),
    "SSTI": (_cwe(1336, "Improper Neutralization of Special Elements Used in a Template Engine"), _T1190),
    "NoSQL": (_cwe(943, "Improper Neutralization of Special Elements in Data Query Logic"), _T1190),
}


def references_for(mode: str, payload_classes) -> tuple[Reference, ...]:
    """The standard identifiers for a verdict: the weakness and technique for each
    injection class observed, plus the recon technique when the actor enumerated.
    De-duplicated by id, in a stable order (classes first, alphabetical)."""
    collected: list[Reference] = []
    for name in sorted(payload_classes):
        collected.extend(_BY_CLASS.get(name, ()))
    if mode == "recon":
        collected.extend(_RECON)

    seen, unique = set(), []
    for reference in collected:
        if reference.id not in seen:
            seen.add(reference.id)
            unique.append(reference)
    return tuple(unique)


_FIX_BY_CLASS: dict[str, str] = {
    "SQLi": "Build the query with bound parameters (prepared statements); never paste a request value "
            "into SQL. Validate the parameter's type and length first.",
    "XSS": "Encode every request value for the context it is written into (HTML, attribute, script), "
           "and add a Content-Security-Policy that forbids inline script.",
    "path-traversal": "Resolve the requested file against a fixed base directory and refuse anything "
                      "that leaves it; do not build file paths from request values.",
    "command-injection": "Do not pass request values to a shell. Call the program with an argument "
                         "list, or replace the shell-out with a library call.",
    "log4shell": "Upgrade the logging library to a release without message lookups and never log raw "
                 "request values through a formatter that evaluates them.",
    "SSTI": "Never render a template built from request input; pass request values only as data to a "
            "fixed template.",
    "NoSQL": "Cast request values to the expected scalar type before they reach the query, so an "
             "operator object cannot be smuggled in.",
}
_FIX_RECON = ("This path was found by guessing. If it should not be public, remove it or put it "
              "behind authentication; if it must exist, make sure it reveals nothing without a session.")
_FIX_UNKNOWN = ("No hostile request on this path is in the current window. Review the reason it was "
                "closed, and reopen it once the app is fixed.")


def remediation_for(modes, payload_classes) -> tuple[str, ...]:
    """A rule-based first suggestion for how to fix what was hit — per injection
    class observed, plus the recon note. It is a starting point from fixed text,
    not an analysis of the app's code."""
    advice = [_FIX_BY_CLASS[name] for name in sorted(payload_classes) if name in _FIX_BY_CLASS]
    if "recon" in modes:
        advice.append(_FIX_RECON)
    return tuple(advice) or (_FIX_UNKNOWN,)


def as_dict(reference: Reference) -> dict:
    return {"scheme": reference.scheme, "id": reference.id,
            "name": reference.name, "url": reference.url}
