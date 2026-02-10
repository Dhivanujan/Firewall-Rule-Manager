import subprocess
import ipaddress
import platform
import logging

# Configure basic logging if logger not yet available
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class FirewallManager:
    def __init__(self):
        self.os_type = platform.system()

    def _validate_ip(self, ip):
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            logging.error(f"Invalid IP address format: {ip}")
            return False

    def _run_command(self, command):
        if self.os_type != "Linux":
            logging.info(f"[Simulation] Executing command: {' '.join(command)}")
            return True, "Simulated execution on non-Linux OS"
        
        try:
            # Using sudo might be necessary if not running as root
            # command.insert(0, "sudo") 
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            return True, result.stdout
        except subprocess.CalledProcessError as e:
            logging.error(f"Command failed: {e.stderr}")
            return False, e.stderr
        except Exception as e:
            logging.error(f"Error executing command: {str(e)}")
            return False, str(e)

    def block_ip(self, ip):
        """Blocks an IP address using iptables."""
        if not self._validate_ip(ip):
            return False

        if self.is_ip_blocked(ip):
            logging.info(f"IP {ip} is already blocked.")
            return True

        logging.info(f"Blocking IP: {ip}")
        # Command: iptables -A INPUT -s <IP> -j DROP
        cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
        success, _ = self._run_command(cmd)
        return success

    def unblock_ip(self, ip):
        """Unblocks an IP address using iptables."""
        if not self._validate_ip(ip):
            return False

        logging.info(f"Unblocking IP: {ip}")
        # Command: iptables -D INPUT -s <IP> -j DROP
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
        success, _ = self._run_command(cmd)
        return success

    def list_blocked_ips(self):
        """Lists all blocked IPs from iptables."""
        # Command: iptables -L INPUT -v -n
        cmd = ["iptables", "-L", "INPUT", "-v", "-n"]
        success, output = self._run_command(cmd)
        if success:
            # In a real scenario, we might parse this output to return a list of IPs
            # For now, we return the raw output or print it
            return output
        return []

    def is_ip_blocked(self, ip):
        """Checks if an IP is currently blocked."""
        # This is a naive check by listing. 
        # Ideally, use iptables -C INPUT -s <IP> -j DROP
        cmd = ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"]
        if self.os_type != "Linux":
            return False # Simulation assumption
            
        try:
            subprocess.run(cmd, check=True, capture_output=True)
            return True
        except subprocess.CalledProcessError:
            return False

if __name__ == "__main__":
    # Simple test
    fw = FirewallManager()
    fw.list_blocked_ips()
    fw.block_ip("192.168.1.100")
    fw.unblock_ip("192.168.1.100")
