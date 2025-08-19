import osquery
from pycpe2 import CPE
from datetime import datetime

class SystemCollector:
    def __init__(self):
        self.osquery = osquery.SpawnInstance()
    
    def collect_with_osquery(self):
        """Cross-platform collection using osquery"""
        return self.osquery.client.query(
            "SELECT * FROM os_version;"
            "SELECT name, version FROM programs;"
            "SELECT * FROM listening_ports;"
            "SELECT * FROM system_info;"
        )

    def windows_specific(self):
        return {
            "drivers": subprocess.check_output("driverquery", shell=True).decode(),
            "event_logs": self._get_windows_events()
        }

    def linux_specific(self):
        return {
            "kernel": subprocess.check_output("uname -r", shell=True).decode().strip(),
            "dpkg_logs": "/var/log/dpkg.log"
        }

    def to_cpe(self, software_list):
        """Convert software list to CPE 2.3 format"""
        return [
            f"cpe:2.3:a:{vendor}:{name}:{version}:*:*:*:*:*:*:*"
            for name, version, vendor in software_list
        ]