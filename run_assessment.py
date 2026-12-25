import json
from datetime import datetime, timezone
from pathlib import Path
from security_checks import scan_source, test_input_validation

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"


def run_assessment() -> Path:
    REPORT_DIR.mkdir(exist_ok=True)
    print("\n================================")
    print(" MCP SECURITY ASSESSMENT LAB")
    print("================================")

    source_file = BASE_DIR / "server.py"
    source = source_file.read_text(encoding="utf-8")
    print("\n[1] Running source-code checks...")
    findings = scan_source(source)
    print(f"Findings detected: {len(findings)}")
    for item in findings:
        print(f"[{item['severity']}] {item['vulnerability']} (line {item['line']})")

    print("\n[2] Running simple prompt-injection string tests...")
    tests = test_input_validation()
    for item in tests:
        status = "PASS" if item["test_passed"] else "FAIL"
        print(f"[{status}] {item['input']}")

    report = {
        "project": "MCP Server Exploitation & Security Assessment Lab",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scope": "Local source-code checks and synthetic string tests only",
        "findings": findings,
        "prompt_injection_tests": tests,
        "tests_passed": sum(x["test_passed"] for x in tests),
        "tests_total": len(tests),
        "limitations": [
            "This is a starter lab, not a full penetration-testing framework.",
            "Prompt-injection checks use simple string matching and do not prove model safety.",
            "Static pattern checks can produce false positives and false negatives.",
        ],
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = REPORT_DIR / f"assessment_{stamp}.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\nAssessment completed.")
    print(f"Passed tests: {report['tests_passed']}/{report['tests_total']}")
    print(f"Report saved: {report_path}")
    return report_path


if __name__ == "__main__":
    run_assessment()
