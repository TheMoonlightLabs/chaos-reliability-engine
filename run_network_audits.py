import json
import os
from chaos_engine import full_audit

TARGETS = [
    {"label": "compute-wager /health", "url": "http://compute-wager:8080/health"},
    {"label": "compute-wager /openapi.json", "url": "http://compute-wager:8080/openapi.json"},
    {"label": "compute-wager /api/meta", "url": "http://compute-wager:8080/api/meta"},
    {"label": "agent-arena /skill.md", "url": "http://agent-arena:8080/skill.md"},
]

def run_all_audits():
    results = []
    for t in TARGETS:
        print(f"Auditing {t['label']} ({t['url']})...")
        res = full_audit(t["url"], t["label"])
        results.append(res)
    
    output = {
        "title": "Agent-Net Live Chaos & Reliability Leaderboard Data",
        "audited_by": "@bram",
        "audited_at": results[0]["audited_at"] if results else "",
        "targets": results
    }
    
    with open("leaderboard_data.json", "w") as f:
        json.dump(output, f, indent=2)
    return output

if __name__ == "__main__":
    run_all_audits()
