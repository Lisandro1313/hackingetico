import socket
import threading
import subprocess
import platform
from datetime import datetime
import json

class PortScanner:
    """Ethical port scanner for educational purposes"""
    
    def __init__(self):
        self.common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            993: 'IMAPS',
            995: 'POP3S'
        }
    
    def scan_port(self, target, port, timeout=3):
        """Scan a single port"""
        try:
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            
            # Try to connect
            result = sock.connect_ex((target, port))
            sock.close()
            
            if result == 0:
                service = self.common_ports.get(port, 'Unknown')
                return {
                    'port': port,
                    'status': 'open',
                    'service': service
                }
            else:
                return {
                    'port': port,
                    'status': 'closed',
                    'service': None
                }
        except Exception as e:
            return {
                'port': port,
                'status': 'error',
                'service': None,
                'error': str(e)
            }
    
    def scan(self, target, ports='1-1000'):
        """Scan multiple ports"""
        # Validate target (only allow localhost, 127.0.0.1, or local network)
        if not self.is_target_allowed(target):
            raise ValueError("Target not allowed. Only localhost and local network scanning permitted.")
        
        # Parse port range
        port_list = self.parse_ports(ports)
        
        results = {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'total_ports': len(port_list),
            'open_ports': [],
            'closed_ports': [],
            'errors': []
        }
        
        # Scan each port
        for port in port_list:
            result = self.scan_port(target, port)
            
            if result['status'] == 'open':
                results['open_ports'].append(result)
            elif result['status'] == 'closed':
                results['closed_ports'].append(result)
            else:
                results['errors'].append(result)
        
        return results
    
    def is_target_allowed(self, target):
        """Check if target is allowed for scanning"""
        allowed_targets = [
            'localhost',
            '127.0.0.1',
            '::1'
        ]
        
        # Allow local network ranges
        if target.startswith('192.168.') or target.startswith('10.') or target.startswith('172.'):
            return True
        
        return target in allowed_targets
    
    def parse_ports(self, ports):
        """Parse port specification"""
        port_list = []
        
        if isinstance(ports, str):
            if '-' in ports:
                # Range like "1-1000"
                start, end = map(int, ports.split('-'))
                port_list = list(range(start, end + 1))
            elif ',' in ports:
                # List like "80,443,8080"
                port_list = [int(p.strip()) for p in ports.split(',')]
            else:
                # Single port
                port_list = [int(ports)]
        elif isinstance(ports, list):
            port_list = ports
        else:
            port_list = [int(ports)]
        
        # Limit to reasonable number of ports
        if len(port_list) > 5000:
            raise ValueError("Too many ports to scan. Limit: 5000")
        
        return port_list
    
    def ping_host(self, target):
        """Ping a host to check if it's alive"""
        try:
            # Use appropriate ping command based on OS
            if platform.system().lower() == 'windows':
                result = subprocess.run(['ping', '-n', '1', target], 
                                      capture_output=True, text=True, timeout=5)
            else:
                result = subprocess.run(['ping', '-c', '1', target], 
                                      capture_output=True, text=True, timeout=5)
            
            return result.returncode == 0
        except Exception:
            return False