"""
Scoring and enrichment logic for SentinelTi.

This module combines the ML URL classifier output with heuristic
signals to produce a final label, risk level, and explanations
suitable for CLI and API consumers.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict

import ipaddress
import re
from urllib.parse import urlparse

from .heuristics import analyze_url
from .resolution import resolve_hostname_to_ip
from .ml.service import score_url as ml_score_url
from .reputation import lookup_ip_reputation


TRUSTED_DOMAINS = {
    "google.com",
    "accounts.google.com",
    "microsoftonline.com",
    "netflix.com",
    "paypal.com",
    "amazon.com",
}

KNOWN_SUSPICIOUS_IPS = {
    "203.0.113.66",
    "198.51.100.200",
}


def _classify_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if obj.is_loopback:
        return "loopback"
    if obj.is_private:
        return "private"
    if obj.is_reserved:
        return "reserved"
    return "public"


def build_explanation(result: Dict[str, Any]) -> Dict[str, Any]:
    final_label = result.get("final_label", "suspicious")
    risk = result.get("risk", "medium")
    prob_malicious = float(result.get("prob_malicious", 0.0))
    reasons = list(result.get("reasons", []))
    heuristic = result.get("heuristic", {}) or {}
    features = heuristic.get("features", {}) or {}
    infrastructure = result.get("infrastructure", {}) or {}

    if final_label == "malicious":
        summary = (
            "This URL looks likely malicious and should be treated as unsafe."
        )
    elif final_label == "suspicious":
        summary = (
            "This URL shows suspicious traits and should be handled carefully."
        )
    else:
        summary = (
            "This URL currently appears low risk, although no automated check is perfect."
        )

    # Lead with a concrete finding before general model evidence.
    if infrastructure.get("reputation") == "suspicious":
        evidence = "The IP address is on our local warning list."
    elif infrastructure.get("infra_flag") == "suspicious_infra":
        evidence = "This hostname points to a private or loopback address."
    elif features.get("has_homoglyph_brand_pattern") or features.get("has_m_rn_homoglyph"):
        evidence = "The hostname uses look-alike characters often seen in phishing domains."
    elif infrastructure.get("infra_flag") == "internal":
        evidence = "This looks like a local or internal address."
    elif features.get("is_ip_host"):
        evidence = "This link uses an IP address instead of a domain name."
    elif features.get("has_at_symbol"):
        evidence = "An @ symbol can hide the real destination."
    elif heuristic.get("reasons"):
        evidence = heuristic["reasons"][0]
    elif prob_malicious >= 0.60:
        evidence = "The model found patterns common in malicious URLs."
    else:
        evidence = "The model and URL checks found no strong warning signs."

    why_parts = [evidence]
    dns = infrastructure.get("dns_resolution")
    if dns == "failed":
        why_parts.append("We couldn’t check DNS or IP reputation.")
    elif dns == "not_attempted":
        why_parts.append("DNS and IP reputation were not checked.")
    elif dns == "resolved" and infrastructure.get("reputation") == "unknown":
        why_parts.append("We found an IP address, but its reputation is unknown.")

    if final_label == "malicious":
        user_action = (
            "Do not open the link, do not enter credentials, and do not download anything from it."
        )
    elif final_label == "suspicious":
        user_action = (
            "Avoid signing in or downloading files until you verify the sender and destination independently."
        )
    else:
        user_action = (
            "Verify the domain before signing in or sharing personal information."
        )

    technical_notes: list[str] = []
    if reasons:
        technical_notes.extend(reasons[:3])

    return {
        "summary": summary,
        "why_flagged": " ".join(why_parts),
        "user_action": user_action,
        "technical_notes": technical_notes,
        "risk": risk,
        "final_label": final_label,
    }


def normalize_scan_url(address: str) -> str:
    """Use HTTPS for a bare web host without rewriting the path or query."""
    address = address.strip()
    bare = address.removeprefix("//")

    # Inspect only the authority. A path or query can itself contain a URL.
    authority = re.split(r"[/#?]", bare, maxsplit=1)[0]
    if not authority or authority.endswith(":") or "@" in authority or "\\" in authority:
        return address
    try:
        parsed = urlparse("//" + authority)
        host = parsed.hostname
        _ = parsed.port  # Raises ValueError for invalid or out-of-range ports.
        if not host or any(c.isspace() for c in authority):
            return address
        if ":" in host:
            if not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority):
                return address
            ipaddress.IPv6Address(host)
        elif host != "localhost":
            labels = host.removesuffix(".").encode("idna").decode("ascii").split(".")
            if len(labels) < 2 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                for label in labels
            ):
                return address
    except ValueError:
        # Do not turn malformed host or port text into a new DNS request.
        return address
    return "https://" + bare


def enrich_score(url: str) -> Dict[str, Any]:
    """
    Run the ML model and heuristics on a URL and return an enriched result.

    Returns a dict with at least:
      - url
      - label (ML label)
      - prob_malicious (float)
      - heuristic (nested dict)
      - final_label: 'benign' | 'suspicious' | 'malicious'
      - risk: 'low' | 'medium' | 'high'
      - reasons: list[str]
    """
    submitted = url.strip()
    url = normalize_scan_url(submitted)
    ml_result = ml_score_url(url)
    heur = analyze_url(url)

    p = float(ml_result["prob_malicious"])
    h = float(heur.score)

    if (p >= 0.90 and h >= 1.5) or h >= 3.5:
        final_label = "malicious"
        risk = "high"
    elif p <= 0.05 and h == 0.0:
        final_label = "benign"
        risk = "low"
    elif p <= 0.10 and h < 1.5:
        final_label = "benign"
        risk = "low"
    elif p >= 0.60 or h >= 1.5:
        final_label = "suspicious"
        risk = "medium"
    else:
        if h > 0.0:
            final_label = "suspicious"
            risk = "medium"
        else:
            final_label = "benign"
            risk = "low"

    parsed = urlparse(url)
    host = parsed.hostname or ""

    parts = host.split(".")
    base_host = ".".join(parts[-2:]) if len(parts) >= 2 else host

    if base_host in TRUSTED_DOMAINS and p < 0.90:
        if h < 2.0:
            final_label = "benign"
            risk = "low"

    resolved_ip: str | None = None
    if host:
        resolved_ip = resolve_hostname_to_ip(host)

    reasons: list[str] = []

    reasons.append(f"Model score {p:.2f} on a scale from 0 to 1.")

    heuristic_reasons = list(heur.reasons)
    if heuristic_reasons:
        reasons.append(
            "Heuristic analysis flagged the following indicators: "
            + "; ".join(heuristic_reasons)
        )

    if not heuristic_reasons and final_label == "benign":
        reasons.append(
            "No strong warning signs in the URL itself."
        )
    elif not heuristic_reasons and final_label != "benign":
        reasons.append(
            "Flagged primarily by the ML classifier score."
        )

    dns_resolution = (
        "not_attempted"
        if not host
        else "resolved"
        if resolved_ip
        else "failed"
    )
    if dns_resolution == "failed":
        reasons.append(
            "DNS enrichment was unavailable; this verdict is based on URL and heuristic signals only."
        )

    ip_class = _classify_ip(resolved_ip)

    infra_note: str | None = None
    if host and not heur.features.get("is_internal"):
        if ip_class in {"private", "loopback"}:
            infra_note = (
                "Infrastructure anomaly: external-looking hostname resolves to an internal "
                "or loopback IP address; this can indicate DNS rebinding, tunneling, or "
                "exposed internal services."
            )

    if infra_note:
        reasons.append(infra_note)

    rep_result = (
        lookup_ip_reputation(
            resolved_ip,
            suspicious_ips=KNOWN_SUSPICIOUS_IPS,
            external_provider=None,
        )
        if resolved_ip
        else None
    )
    reputation: str | None = rep_result.reputation if rep_result else "unknown"

    if reputation == "suspicious":
        reasons.append(
            "Infrastructure: resolved IP appears in a locally maintained suspicious IP list."
        )

    heuristic_dict = asdict(heur)
    infra_flag = "normal"

    has_homoglyph = heuristic_dict.get("features", {}).get("has_m_rn_homoglyph")
    if has_homoglyph:
        reasons.append(
            "URL hostname includes a known homoglyph brand pattern "
            "(e.g., rn vs m or vv vs w), often used in phishing domains."
        )

    is_internal = heuristic_dict.get("features", {}).get("is_internal")
    if is_internal:
        infra_flag = "internal"

    if reputation == "suspicious" or (
        ip_class in {"private", "loopback"} and not is_internal
    ):
        infra_flag = "suspicious_infra"
        # Apply a warning floor after trusted-domain exceptions. Never downgrade.
        if final_label == "benign":
            final_label, risk = "suspicious", "medium"

    infra = {
        "ip": resolved_ip,
        "dns_resolution": dns_resolution,
        "ip_class": ip_class,
        "is_internal": is_internal,
        "tld": heuristic_dict.get("features", {}).get("tld"),
        "asn": None,
        "provider": None,
        "reputation": reputation,
        "infra_flag": infra_flag,
        "reputation_source": rep_result.source if rep_result else None,
    }

    enriched = {
        **ml_result,
        "url": submitted,
        "heuristic": heuristic_dict,
        "final_label": final_label,
        "risk": risk,
        "reasons": reasons,
        "infrastructure": infra,
    }
    enriched["explanation"] = build_explanation(enriched)
    return enriched
