import json
import os
from datetime import datetime


class SessionManager:

    def __init__(self, target):

        self.target = target
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.session_file = f"session_{self.session_id}.json"

        self.data = {
            "session_id": self.session_id,
            "target": target,
            "start_time": datetime.now().isoformat(),
            "status": "running",
            "findings": []
        }

        self._save()

    # --------------------------------
    # SAVE SESSION
    # --------------------------------
    def _save(self):

        with open(self.session_file, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=4)

    # --------------------------------
    # ADD FINDINGS PROGRESSIVELY
    # --------------------------------
    def add_findings(self, findings):

        if findings:
            self.data["findings"].extend(findings)
            self._save()

    # --------------------------------
    # COMPLETE SESSION
    # --------------------------------
    def complete(self):

        self.data["status"] = "completed"
        self.data["end_time"] = datetime.now().isoformat()
        self._save()

    # --------------------------------
    # RESUME SESSION
    # --------------------------------
    @staticmethod
    def resume(session_file):

        if not os.path.exists(session_file):
            return None

        with open(session_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        return data