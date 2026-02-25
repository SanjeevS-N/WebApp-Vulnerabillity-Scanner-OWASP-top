import json
from datetime import datetime


class ReportGenerator:

    def __init__(self, target, findings=None):
        self.target = target
        self.findings = findings if findings else []
        self.scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def add_finding(self, finding):
        self.findings.append(finding)

    def generate_console_report(self):

        print("\n========== SCAN REPORT ==========")
        print(f"Target: {self.target}")
        print(f"Scan Time: {self.scan_time}")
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

    def generate_json_report(self):

        filename = f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        report_data = {
            "target": self.target,
            "scan_time": self.scan_time,
            "total_findings": len(self.findings),
            "findings": self.findings
        }

        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4)

        print(f"\nJSON report saved as: {filename}")