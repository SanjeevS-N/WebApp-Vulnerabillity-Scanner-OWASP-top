import json
from datetime import datetime
from collections import defaultdict


class ReportGenerator:

    def __init__(self, target, findings):
        self.target = target
        self.findings = findings
        self.timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    # --------------------------------
    # CONSOLE REPORT
    # --------------------------------
    def generate_console_report(self):

        print("\n========== SCAN REPORT ==========")
        print(f"Target: {self.target}")
        print(f"Total Findings: {len(self.findings)}")

        summary = self._summarize_severity()

        print("\nSeverity Summary:")
        for severity in ["High", "Medium", "Low", "Info"]:
            print(f"{severity}: {summary.get(severity, 0)}")

        print("\nDetailed Findings:\n")

        for finding in self.findings:
            print("-" * 50)
            for key, value in finding.items():
                print(f"{key}: {value}")

        # Auto-generate files
        self.generate_json_report()
        self.generate_html_report()

    # --------------------------------
    # JSON REPORT
    # --------------------------------
    def generate_json_report(self):

        filename = f"scan_report_{self.timestamp}.json"

        with open(filename, "w", encoding="utf-8") as f:
            json.dump({
                "target": self.target,
                "timestamp": self.timestamp,
                "total_findings": len(self.findings),
                "findings": self.findings
            }, f, indent=4)

        print(f"\n[+] JSON report saved: {filename}")

    # --------------------------------
    # HTML REPORT
    # --------------------------------
    def generate_html_report(self):

        filename = f"scan_report_{self.timestamp}.html"

        summary = self._summarize_severity()

        html_content = f"""
        <html>
        <head>
            <title>OWASP Scanner Report</title>
            <style>
                body {{ font-family: Arial; background: #f4f4f4; padding: 20px; }}
                h1 {{ color: #333; }}
                .card {{
                    background: white;
                    padding: 15px;
                    margin-bottom: 15px;
                    border-radius: 5px;
                    box-shadow: 0px 2px 5px rgba(0,0,0,0.1);
                }}
                .High {{ border-left: 5px solid red; }}
                .Medium {{ border-left: 5px solid orange; }}
                .Low {{ border-left: 5px solid blue; }}
                .Info {{ border-left: 5px solid gray; }}
            </style>
        </head>
        <body>
            <h1>OWASP Scanner Report</h1>
            <p><strong>Target:</strong> {self.target}</p>
            <p><strong>Scan Time:</strong> {self.timestamp}</p>
            <p><strong>Total Findings:</strong> {len(self.findings)}</p>

            <h2>Severity Summary</h2>
            <ul>
                <li>High: {summary.get("High", 0)}</li>
                <li>Medium: {summary.get("Medium", 0)}</li>
                <li>Low: {summary.get("Low", 0)}</li>
                <li>Info: {summary.get("Info", 0)}</li>
            </ul>

            <h2>Findings</h2>
        """

        for finding in self.findings:

            severity = finding.get("severity", "Info")

            html_content += f"""
            <div class="card {severity}">
                <h3>{finding.get("name", "Unknown")}</h3>
                <p><strong>Category:</strong> {finding.get("owasp_category", "")}</p>
                <p><strong>Severity:</strong> {severity}</p>
                <p><strong>Confidence:</strong> {finding.get("confidence", "")}</p>
            """

            for key, value in finding.items():
                if key not in ["name", "owasp_category", "severity", "confidence"]:
                    html_content += f"<p><strong>{key}:</strong> {value}</p>"

            html_content += "</div>"

        html_content += "</body></html>"

        with open(filename, "w", encoding="utf-8") as f:
            f.write(html_content)

        print(f"[+] HTML report saved: {filename}")

    # --------------------------------
    # SEVERITY SUMMARY
    # --------------------------------
    def _summarize_severity(self):

        summary = defaultdict(int)

        for finding in self.findings:
            severity = finding.get("severity", "Info")
            summary[severity] += 1

        return summary