import json
from datetime import datetime


class ReportGenerator:

    def __init__(self, target):
        self.target = target
        self.findings = []
        self.start_time = datetime.now()

    # ----------------------------------------
    # ADD FINDING
    # ----------------------------------------
    def add_finding(self, finding):
        self.findings.append(finding)

    # ----------------------------------------
    # GENERATE CONSOLE REPORT
    # ----------------------------------------
    def generate_console_report(self):

        print("\n========== SCAN REPORT ==========")
        print(f"Target: {self.target}")
        print(f"Total Findings: {len(self.findings)}\n")

        severity_count = {
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for finding in self.findings:
            severity = finding.get("severity", "Low")
            if severity in severity_count:
                severity_count[severity] += 1

        print("Severity Summary:")
        for level, count in severity_count.items():
            print(f"{level}: {count}")

        print("\nDetailed Findings:\n")

        for finding in self.findings:
            print("-" * 50)
            for key, value in finding.items():
                print(f"{key}: {value}")

    # ----------------------------------------
    # GENERATE JSON REPORT
    # ----------------------------------------
    def generate_json_report(self, filename="report.json"):

        report_data = {
            "target": self.target,
            "scan_time": str(self.start_time),
            "total_findings": len(self.findings),
            "findings": self.findings
        }

        with open(filename, "w") as f:
            json.dump(report_data, f, indent=4)

        print(f"\nJSON report saved as {filename}")
