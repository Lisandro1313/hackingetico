import re
import os
import json
from datetime import datetime, timedelta
from collections import defaultdict, Counter

class LogAnalyzer:
    """SIEM-like log analyzer for security monitoring"""
    
    def __init__(self):
        self.patterns = {
            'apache_common': r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) (?P<protocol>\S+)" (?P<status>\d+) (?P<size>\S+)',
            'nginx': r'(?P<ip>\S+) - \S+ \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) (?P<protocol>\S+)" (?P<status>\d+) (?P<size>\d+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"',
            'iis': r'(?P<timestamp>\S+ \S+) (?P<server_ip>\S+) (?P<method>\S+) (?P<url>\S+) (?P<query>\S+) (?P<port>\d+) (?P<username>\S+) (?P<client_ip>\S+) (?P<user_agent>[^"]*) (?P<referer>\S+) (?P<status>\d+) (?P<substatus>\d+) (?P<win32_status>\d+) (?P<time_taken>\d+)',
            'flask': r'\[(?P<timestamp>[^\]]+)\] (?P<level>\w+) in (?P<module>\w+): (?P<message>.*)'
        }
        
        self.attack_patterns = {
            'sql_injection': [
                r"(?i)(union\s+select|select\s+.*from|insert\s+into|update\s+.*set|delete\s+from)",
                r"(?i)(\bor\b\s+\d+\s*=\s*\d+|\band\b\s+\d+\s*=\s*\d+)",
                r"(?i)(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)"
            ],
            'xss': [
                r"(?i)(<script|javascript:|on\w+\s*=)",
                r"(?i)(alert\s*\(|confirm\s*\(|prompt\s*\()",
                r"(?i)(<iframe|<object|<embed)"
            ],
            'lfi': [
                r"(?i)(\.\.\/|\.\.\\)",
                r"(?i)(\/etc\/passwd|\/proc\/|\/var\/log\/)",
                r"(?i)(file:\/\/|php:\/\/)"
            ],
            'directory_traversal': [
                r"(?i)(\.\.\/){2,}",
                r"(?i)(\.\.\\){2,}",
                r"(?i)(%2e%2e%2f|%2e%2e%5c)"
            ],
            'command_injection': [
                r"(?i)(\||\||;|&&|\$\(|\`)",
                r"(?i)(cat\s+|ls\s+|pwd|whoami|id\s+)",
                r"(?i)(nc\s+|netcat|wget\s+|curl\s+)"
            ],
            'brute_force': [
                r"(?i)(login|admin|wp-login)",
                r"(?i)(password|passwd|pass)"
            ]
        }
        
        self.suspicious_user_agents = [
            'sqlmap', 'nikto', 'nmap', 'burp', 'scanner', 'bot',
            'crawler', 'spider', 'python-requests', 'curl', 'wget'
        ]
        
        self.suspicious_extensions = [
            '.php', '.asp', '.aspx', '.jsp', '.cgi', '.pl'
        ]
    
    def analyze(self, log_file, analysis_type='security'):
        """Analyze log file for security issues"""
        if not os.path.exists(log_file):
            raise ValueError(f"Log file not found: {log_file}")
        
        results = {
            'file': log_file,
            'timestamp': datetime.now().isoformat(),
            'analysis_type': analysis_type,
            'total_entries': 0,
            'alerts': [],
            'statistics': {},
            'summary': {}
        }
        
        # Read and parse log entries
        entries = self.parse_log_file(log_file)
        results['total_entries'] = len(entries)
        
        if analysis_type == 'security':
            results = self.security_analysis(entries, results)
        elif analysis_type == 'traffic':
            results = self.traffic_analysis(entries, results)
        elif analysis_type == 'errors':
            results = self.error_analysis(entries, results)
        else:
            results = self.comprehensive_analysis(entries, results)
        
        return results
    
    def parse_log_file(self, log_file):
        """Parse log file and extract entries"""
        entries = []
        
        try:
            with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    entry = self.parse_log_entry(line, line_num)
                    if entry:
                        entries.append(entry)
        
        except Exception as e:
            raise ValueError(f"Error reading log file: {str(e)}")
        
        return entries
    
    def parse_log_entry(self, line, line_num):
        """Parse a single log entry"""
        for log_type, pattern in self.patterns.items():
            match = re.match(pattern, line)
            if match:
                entry = match.groupdict()
                entry['line_number'] = line_num
                entry['log_type'] = log_type
                entry['raw_line'] = line
                return entry
        
        # If no pattern matches, create a generic entry
        return {
            'line_number': line_num,
            'log_type': 'unknown',
            'raw_line': line,
            'content': line
        }
    
    def security_analysis(self, entries, results):
        """Perform security-focused analysis"""
        ip_requests = defaultdict(int)
        status_codes = Counter()
        attack_attempts = []
        suspicious_ips = set()
        
        for entry in entries:
            # Count requests per IP
            if 'ip' in entry:
                ip_requests[entry['ip']] += 1
            
            # Count status codes
            if 'status' in entry:
                status_codes[entry['status']] += 1
            
            # Check for attack patterns
            url = entry.get('url', '')
            user_agent = entry.get('user_agent', '')
            
            # Check for attack patterns in URL
            for attack_type, patterns in self.attack_patterns.items():
                for pattern in patterns:
                    if re.search(pattern, url):
                        attack_attempts.append({
                            'type': attack_type,
                            'pattern': pattern,
                            'url': url,
                            'ip': entry.get('ip', 'unknown'),
                            'timestamp': entry.get('timestamp', 'unknown'),
                            'line_number': entry['line_number']
                        })
                        if 'ip' in entry:
                            suspicious_ips.add(entry['ip'])
            
            # Check for suspicious user agents
            for suspicious_ua in self.suspicious_user_agents:
                if suspicious_ua.lower() in user_agent.lower():
                    attack_attempts.append({
                        'type': 'suspicious_user_agent',
                        'pattern': suspicious_ua,
                        'user_agent': user_agent,
                        'ip': entry.get('ip', 'unknown'),
                        'timestamp': entry.get('timestamp', 'unknown'),
                        'line_number': entry['line_number']
                    })
                    if 'ip' in entry:
                        suspicious_ips.add(entry['ip'])
        
        # Identify potential brute force attacks
        brute_force_threshold = 50
        for ip, count in ip_requests.items():
            if count > brute_force_threshold:
                attack_attempts.append({
                    'type': 'potential_brute_force',
                    'ip': ip,
                    'request_count': count,
                    'description': f'IP {ip} made {count} requests (threshold: {brute_force_threshold})'
                })
                suspicious_ips.add(ip)
        
        # Generate alerts
        results['alerts'] = self.generate_security_alerts(attack_attempts, suspicious_ips)
        
        # Statistics
        results['statistics'] = {
            'unique_ips': len(ip_requests),
            'total_requests': sum(ip_requests.values()),
            'status_codes': dict(status_codes),
            'attack_attempts': len(attack_attempts),
            'suspicious_ips': len(suspicious_ips),
            'top_requesting_ips': dict(sorted(ip_requests.items(), key=lambda x: x[1], reverse=True)[:10])
        }
        
        return results
    
    def traffic_analysis(self, entries, results):
        """Perform traffic analysis"""
        hourly_traffic = defaultdict(int)
        url_requests = Counter()
        referers = Counter()
        
        for entry in entries:
            # Hourly traffic
            if 'timestamp' in entry:
                try:
                    # Simple hour extraction
                    hour = entry['timestamp'].split(':')[1] if ':' in entry['timestamp'] else '00'
                    hourly_traffic[hour] += 1
                except:
                    pass
            
            # URL popularity
            if 'url' in entry:
                url_requests[entry['url']] += 1
            
            # Referers
            if 'referer' in entry and entry['referer'] != '-':
                referers[entry['referer']] += 1
        
        results['statistics'] = {
            'hourly_traffic': dict(hourly_traffic),
            'top_urls': dict(url_requests.most_common(20)),
            'top_referers': dict(referers.most_common(10))
        }
        
        return results
    
    def error_analysis(self, entries, results):
        """Analyze error patterns"""
        error_codes = Counter()
        error_urls = Counter()
        
        for entry in entries:
            if 'status' in entry:
                status = entry['status']
                if status.startswith('4') or status.startswith('5'):
                    error_codes[status] += 1
                    if 'url' in entry:
                        error_urls[entry['url']] += 1
        
        results['statistics'] = {
            'error_codes': dict(error_codes),
            'error_urls': dict(error_urls.most_common(20))
        }
        
        return results
    
    def comprehensive_analysis(self, entries, results):
        """Perform comprehensive analysis"""
        results = self.security_analysis(entries, results)
        traffic_stats = self.traffic_analysis(entries, {'statistics': {}})
        error_stats = self.error_analysis(entries, {'statistics': {}})
        
        results['statistics'].update(traffic_stats['statistics'])
        results['statistics'].update(error_stats['statistics'])
        
        return results
    
    def generate_security_alerts(self, attack_attempts, suspicious_ips):
        """Generate security alerts"""
        alerts = []
        
        # Group attacks by type
        attack_by_type = defaultdict(list)
        for attack in attack_attempts:
            attack_by_type[attack['type']].append(attack)
        
        for attack_type, attacks in attack_by_type.items():
            if len(attacks) > 1:
                alert = {
                    'severity': 'HIGH',
                    'type': f'Multiple {attack_type} attempts',
                    'count': len(attacks),
                    'description': f'Detected {len(attacks)} {attack_type} attempts',
                    'first_seen': attacks[0].get('timestamp', 'unknown'),
                    'affected_ips': list(set([a.get('ip', 'unknown') for a in attacks])),
                    'samples': attacks[:3]  # First 3 samples
                }
                alerts.append(alert)
        
        # Suspicious IP alert
        if suspicious_ips:
            alerts.append({
                'severity': 'MEDIUM',
                'type': 'Suspicious IPs detected',
                'count': len(suspicious_ips),
                'description': f'Found {len(suspicious_ips)} suspicious IP addresses',
                'ips': list(suspicious_ips)[:10]  # First 10 IPs
            })
        
        return alerts
    
    def generate_report(self, results, output_file=None):
        """Generate analysis report"""
        if output_file is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_file = f'reports/log_analysis_report_{timestamp}.json'
        
        os.makedirs(os.path.dirname(output_file), exist_ok=True)
        
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        
        return output_file