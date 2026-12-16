import json
import sqlite3
from datetime import datetime, timezone
from audit_chain import DB_PATH, verify_chain


def generate_governance_report(
    annual_loss_exposure_usd: float = 120000.0,
    mitigation_efficiency: float = 0.92,
    annual_solution_cost_usd: float = 18000.0,
) -> dict:
    chain_status = verify_chain(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    total_events = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    blocked_or_quarantined = conn.execute(
        "SELECT COUNT(*) FROM security_events WHERE risk_level = 'HIGH' OR action LIKE '%DENY%' OR action LIKE '%REJECTED%'"
    ).fetchone()[0]
    conn.close()

    # ROSI = ((ALE * Mitigation_Efficiency) - Annual_Cost) / Annual_Cost
    risk_reduced_usd = annual_loss_exposure_usd * mitigation_efficiency
    rosi_percent = round(((risk_reduced_usd - annual_solution_cost_usd) / annual_solution_cost_usd) * 100, 2)

    return {
        "event": "zero_trust_governance_and_rosi_report",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "compliance_audit": {
            "sha256_chain_valid": chain_status["valid"],
            "verified_chain_blocks": chain_status["total_records"],
            "total_logged_events": total_events,
            "threats_blocked_or_isolated": blocked_or_quarantined,
            "zero_trust_maturity": "NIST SP 800-207 Continuous Adaptive Policy Enforcement",
        },
        "economic_rosi_analysis": {
            "annual_loss_expectancy_ale_usd": annual_loss_exposure_usd,
            "mitigation_efficiency": mitigation_efficiency,
            "risk_exposure_avoided_usd": round(risk_reduced_usd, 2),
            "annual_tco_usd": annual_solution_cost_usd,
            "rosi_percentage": f"{rosi_percent}%",
        },
    }


if __name__ == "__main__":
    print(json.dumps(generate_governance_report(), indent=2))
