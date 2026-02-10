import time
import re
import os
from collections import defaultdict, deque
from datetime import datetime

class BruteForceDetector:
    def __init__(self, log_file="/var/log/auth.log", max_attempts=5, time_window=60):
        self.log_file = log_file
        self.max_attempts = max_attempts
        self.time_window = time_window
        self.failed_attempts = defaultdict(deque)  # Store timestamps of failures per IP
        self.file_pos = 0

    def parse_log(self):
        """Reads new lines from the log file."""
        if not os.path.exists(self.log_file):
            # For testing/demo on Windows, we might want to create the file if it doesn't exist 
            # or just return empty if simply strictly following Linux path.
            # We'll return empty to avoid errors on Windows unless a test file is provided.
            return []

        lines = []
        try:
            with open(self.log_file, 'r') as f:
                f.seek(self.file_pos)
                lines = f.readlines()
                self.file_pos = f.tell()
        except Exception as e:
            print(f"Error reading log file: {e}")
        
        return lines

    def check_suspicious_ips(self):
        """Analyzes logs and returns a set of IPs to block."""
        suspicious_ips = set()
        new_lines = self.parse_log()
        
        # Regex for SSH failed login (standard format)
        # Example: "Failed password for root from 192.168.1.5 port 22 ssh2"
        # Example: "Failed password for invalid user admin from 192.168.1.6 port 22 ssh2"
        regex = r"Failed password for (?:invalid user )?.*? from (\d+\.\d+\.\d+\.\d+)"
        
        current_time = time.time()

        for line in new_lines:
            match = re.search(regex, line)
            if match:
                ip = match.group(1)
                self.failed_attempts[ip].append(current_time)

        # Cleanup old attempts and check counts
        for ip, timestamps in list(self.failed_attempts.items()): # safe iteration
            # Remove timestamps older than time_window
            while timestamps and timestamps[0] < current_time - self.time_window:
                timestamps.popleft()
            
            if len(timestamps) >= self.max_attempts:
                suspicious_ips.add(ip)
                # Clear attempts so we don't re-trigger immediately? 
                # Or keep them? Logic implies continuous blocking validation.
                # If we return it, the main loop will block it.
                # We can clear to avoid repeated alerting for the same 5 attempts.
                timestamps.clear()

        return list(suspicious_ips)

if __name__ == "__main__":
    # Test
    detector = BruteForceDetector(log_file="test_auth.log")
    # Simulate writing to log
    with open("test_auth.log", "w") as f:
        f.write("Failed password for root from 10.0.0.1 port 22 ssh2\n")
    
    detector.check_suspicious_ips()
