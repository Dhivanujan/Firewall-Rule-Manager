import time
import json
import argparse
import sys
import os
from src.firewall_manager import FirewallManager
from src.bruteforce_detector import BruteForceDetector
from src.logger import setup_logger

# Load Configuration
CONFIG_PATH = os.path.join("config", "settings.json")
DEFAULT_CONFIG = {
    "max_attempts": 5,
    "time_window": 60,
    "log_path": "/var/log/auth.log",
    "whitelist_ips": []
}

def load_config():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading config: {e}")
    return DEFAULT_CONFIG

config = load_config()
logger = setup_logger(log_file="logs/firewall.log")

def main():
    parser = argparse.ArgumentParser(description="Smart Firewall Controller")
    parser.add_argument("--block", help="Block a specific IP address")
    parser.add_argument("--unblock", help="Unblock a specific IP address")
    parser.add_argument("--list", action="store_true", help="List all blocked IPs")
    parser.add_argument("--start", action="store_true", help="Start the detection daemon")
    
    args = parser.parse_args()

    fw_manager = FirewallManager()
    
    if args.block:
        fw_manager.block_ip(args.block)
        logger.info(f"Manually blocked IP: {args.block}")
        return

    if args.unblock:
        fw_manager.unblock_ip(args.unblock)
        logger.info(f"Manually unblocked IP: {args.unblock}")
        return

    if args.list:
        ips = fw_manager.list_blocked_ips()
        print("Blocked IPs:")
        print(ips)
        return

    # Default action or --start: Run the continuous detection loop
    run_protection_loop(fw_manager)

def run_protection_loop(fw_manager):
    log_path = config.get("log_path", "/var/log/auth.log")
    
    # If on Windows/Testing, we might want to override the log path if it doesn't exist
    if not os.path.exists(log_path):
        logger.warning(f"Log file {log_path} not found. Creating a dummy file for testing purposes at logs/test_auth.log")
        if not os.path.exists("logs"):
             os.makedirs("logs")
        log_path = "logs/test_auth.log"
        # Create it so the detector doesn't fail immediately
        with open(log_path, 'a'): pass
    
    detector = BruteForceDetector(
        log_file=log_path, 
        max_attempts=config.get("max_attempts", 5), 
        time_window=config.get("time_window", 60)
    )
    
    whitelist = set(config.get("whitelist_ips", []))
    
    logger.info(f"Starting Smart Firewall Controller (Monitoring {log_path})...")
    logger.info("Press Ctrl+C to stop.")

    try:
        while True:
            suspicious_ips = detector.check_suspicious_ips()
            
            for ip in suspicious_ips:
                if ip in whitelist:
                    logger.info(f"IP {ip} is suspicious but is in whitelist. Skipping block.")
                    continue
                
                if not fw_manager.is_ip_blocked(ip):
                    logger.warning(f"Brute-force detected from {ip}. Blocking...")
                    if fw_manager.block_ip(ip):
                        logger.info(f"Successfully blocked {ip}")
                    else:
                        logger.error(f"Failed to block {ip}")
            
            time.sleep(5) # Check every 5 seconds
            
    except KeyboardInterrupt:
        logger.info("Stopping Firewall Controller...")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")

if __name__ == "__main__":
    main()
