import os
import platform
import subprocess
from datetime import datetime
from pycpe2 import CPE

try:
    import osquery
except ImportError:
    osquery = None


class SystemCollector:
    def __init__(self):
        self.osquery = None
        if osquery:
            try:
                self.osquery = osquery.SpawnInstance()
                self.osquery.open()
            except Exception as e:
                print(f"[!] Could not initialize osquery: {e}")
                self.osquery = None

    def collect_with_osquery(self):
        """Cross-platform collection using osquery"""
        if not self.osquery:
            return {"error": "osquery not available"}
        try:
            q = """
            SELECT * FROM os_version;
            SELECT name, version FROM programs;
            SELECT * FROM listening_ports;
            SELECT * FROM system_info;
            """
            result = self.osquery.client.query(q)
            return result.json()
        except Exception as e:
            return {"error": str(e)}

    def windows_specific(self):
        if platform.system() != "Windows":
            return {"error": "Not running on Windows"}
        try:
            return {
                "drivers": subprocess.check_output("driverquery", shell=True).decode(errors="ignore"),
                "event_logs": self._get_windows_events()
            }
        except Exception as e:
            return {"error": str(e)}

    def linux_specific(self):
        if platform.system() != "Linux":
            return {"error": "Not running on Linux"}
        try:
            return {
                "kernel": subprocess.check_output("uname -r", shell=True).decode(errors="ignore").strip(),
                "dpkg_logs": self._read_file("/var/log/dpkg.log")
            }
        except Exception as e:
            return {"error": str(e)}

    def _get_windows_events(self):
        # Placeholder for actual Windows event log collection
        return "Windows event logs collection not implemented."

    def _read_file(self, filepath):
        try:
            with open(filepath, "r") as f:
                return f.read()
        except Exception as e:
            return f"Could not read {filepath}: {e}"

    def to_cpe(self, software_list):
        """
        Convert software list to CPE 2.3 format strings.
        Expects software_list as a list of (name, version, vendor?) tuples.
        """
        cpe_strings = []
        for entry in software_list:
            if len(entry) == 2:
                name, version = entry
                vendor = "unknown"
            else:
                name, version, vendor = entry

            try:
                cpe_str = f"cpe:2.3:a:{vendor}:{name}:{version}:*:*:*:*:*:*:*"
                CPE(cpe_str)  # validate
                cpe_strings.append(cpe_str)
            except Exception:
                continue
        return cpe_strings

    def get_cpe_list_for_query(self, software_list):
        return {"cpe_list": self.to_cpe(software_list)}
