"""Stable operator-facing output for the Linux admission utility."""
from __future__ import annotations

import json


def render_text(result):
    status={'success':'ALLOWED','admission_rejection':'DENIED','infrastructure_failure':'ERROR'}[result['outcome']]
    lines=[
        f"Admission: {status}",
        f"Mode: {result['mode']} (C2 is the production default)",
        f"Reason: {result['reason']}",
        f"Model loader called: {'yes' if result['loader_called'] else 'no'}",
        f"Release snapshot SHA-256: {result['release_sha256'] or 'unavailable'}",
        f"Total: {result['timings']['total']:.6f} s",
    ]
    for phase in ('staging','format_input','signature_integrity','policy','load_inference'):
        value=result['timings'][phase]
        lines.append(f"  {phase}: {'skipped' if value is None else f'{value:.6f} s'}")
    if result['predictions'] is not None:
        lines.append('Predictions: '+json.dumps(result['predictions'],ensure_ascii=False))
    return '\n'.join(lines)
