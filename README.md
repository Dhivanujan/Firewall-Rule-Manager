# Smart Firewall Controller

## Project Overview
Smart Firewall Controller is a cybersecurity tool designed to automatically manage firewall rules on Linux systems. It detects brute-force login attempts by monitoring system logs (specifically SSH logs) and blocks suspicious IP addresses using `iptables`. The project is modular, easy to configure, and serves as a foundational framework for automated active defense systems.

## Features
- **Automated Blocking**: Automatically blocks IPs exceeding a configured number of failed login attempts.
- **Brute-force Detection**: Monitors `/var/log/auth.log` for repeated authentication failures.
- **Whitelist Support**: Prevents blocking of trusted IP addresses.
- **Configurable Rules**: Easy customization of `max_attempts`, `time_window`, and `whitelist_ips` via JSON config.
- **Manual Control**: CLI arguments to manually block/unblock IPs or list current rules.
- **Logging**: Detailed activity logs stored in `logs/firewall.log`.

## Folder Structure
```
Firewall Rule Manager/
│
├── src/
│   ├── __init__.py
│   ├── main.py                # Main controller script
│   ├── firewall_manager.py    # iptables wrapper functions
│   ├── bruteforce_detector.py # Log monitoring logic
│   └── logger.py              # Logging configuration
│
├── config/
│   └── settings.json          # Configuration file
│
├── logs/
│   └── firewall.log           # Application logs
│
├── tests/
│   ├── __init__.py
│   └── test_bruteforce.py     # Unit tests
│
├── requirements.txt
└── README.md
```

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Dhivanujan/Firewall-Rule-Manager.git
   cd "Firewall Rule Manager"
   ```

2. **Dependencies:**
   The project primarily uses Python standard libraries.
   Ensure you have Python 3 installed.
   ```bash
   python --version
   ```

3. **Linux Prerequisites:**
   This tool uses `iptables`. Ensure it is installed and you have root privileges:
   ```bash
   sudo apt-get install iptables
   ```

## Usage

**Note:** Run with `sudo` permissions to modify firewall rules.

### 1. Start Automatic Protection
Runs the main loop to monitor logs and block IPs.
```bash
sudo python src/main.py --start
```
Or simply:
```bash
sudo python src/main.py
```

### 2. Manual Blocking
Block a specific IP address manually:
```bash
sudo python src/main.py --block 192.168.1.100
```

### 3. Manual Unblocking
Unblock an IP address:
```bash
sudo python src/main.py --unblock 192.168.1.100
```

### 4. List Blocked IPs
View currently blocked IP addresses:
```bash
sudo python src/main.py --list
```

## Configuration
Edit `config/settings.json` to customize behavior:
```json
{
    "max_attempts": 5,             // Failures before blocking
    "time_window": 60,             // Time window in seconds
    "log_path": "/var/log/auth.log", // Log file to monitor
    "whitelist_ips": ["127.0.0.1"] // IPs to never block
}
```

## Testing
Run the included tests to verify detection logic:
```bash
python -m unittest discover tests
```

## Future Improvements
- **Email Notifications**: Alert admins when an IP is blocked.
- **Database Integration**: Store blocked IPs in SQLite/PostgreSQL for persistence across reboots.
- **Web Dashboard**: A simple Flask/Django interface to view logs and manage rules.
- **IPv6 Support**: Extend `firewall_manager.py` to support `ip6tables`.
- **Systemd Service**: Create a service file to run the controller as a background daemon.
