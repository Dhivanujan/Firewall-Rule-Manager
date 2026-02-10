import unittest
import os
import time
import shutil
from src.bruteforce_detector import BruteForceDetector

class TestBruteForceDetector(unittest.TestCase):
    def setUp(self):
        self.test_log = "tests/test_auth.log"
        # Ensure clean state
        if os.path.exists(self.test_log):
            os.remove(self.test_log)
        with open(self.test_log, 'w') as f:
            f.write("") # Create empty file

    def tearDown(self):
        if os.path.exists(self.test_log):
            os.remove(self.test_log)

    def test_detection(self):
        detector = BruteForceDetector(log_file=self.test_log, max_attempts=3, time_window=10)
        
        # Determine current time to ensure log timestamps are "fresh" if I were parsing timestamps from logs
        # But the current implementation uses the time of reading/processing in `check_suspicious_ips`.
        # Wait, let's check `bruteforce_detector.py`.
        # `current_time = time.time()` is used in `check_suspicious_ips`.
        # `self.failed_attempts[ip].append(current_time)` happens when a line is read.
        # So I just need to write lines and call `check_suspicious_ips`.
        
        # Write 2 failures (under limit)
        with open(self.test_log, 'a') as f:
            f.write("Failed password for user from 192.168.1.100 port 22 ssh2\n")
            f.write("Failed password for user from 192.168.1.100 port 22 ssh2\n")
        
        ips = detector.check_suspicious_ips()
        self.assertEqual(len(ips), 0, "Should not detect with only 2 attempts")

        # Write 1 more failure (reaching limit of 3)
        with open(self.test_log, 'a') as f:
            f.write("Failed password for user from 192.168.1.100 port 22 ssh2\n")
        
        # Need to reset file position? No, `parse_log` keeps track of `self.file_pos`.
        ips = detector.check_suspicious_ips()
        self.assertIn("192.168.1.100", ips, "Should detect IP after 3rd attempt")

if __name__ == "__main__":
    unittest.main()
