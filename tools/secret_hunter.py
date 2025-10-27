import os
import re
import hashlib
from pathlib import Path
from datetime import datetime
import json

class SecretHunter:
    """Secret and credential hunter for code auditing"""
    
    def __init__(self):
        self.patterns = {
            'api_keys': [
                r'api[_-]?key["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{20,})',
                r'apikey["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{20,})',
                r'api[_-]?secret["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{20,})'
            ],
            'passwords': [
                r'password["\'\s]*[:=]["\'\s]*([^\s"\']{4,})',
                r'passwd["\'\s]*[:=]["\'\s]*([^\s"\']{4,})',
                r'pwd["\'\s]*[:=]["\'\s]*([^\s"\']{4,})'
            ],
            'tokens': [
                r'token["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{10,})',
                r'access[_-]?token["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{10,})',
                r'auth[_-]?token["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{10,})'
            ],
            'database': [
                r'db[_-]?password["\'\s]*[:=]["\'\s]*([^\s"\']{4,})',
                r'database[_-]?password["\'\s]*[:=]["\'\s]*([^\s"\']{4,})',
                r'connection[_-]?string["\'\s]*[:=]["\'\s]*([^\s"\']{10,})'
            ],
            'aws': [
                r'AKIA[0-9A-Z]{16}',  # AWS Access Key
                r'aws[_-]?access[_-]?key["\'\s]*[:=]["\'\s]*([A-Z0-9]{20})',
                r'aws[_-]?secret["\'\s]*[:=]["\'\s]*([a-zA-Z0-9/+=]{40})'
            ],
            'github': [
                r'gh[sp]_[a-zA-Z0-9]{36}',  # GitHub tokens
                r'github[_-]?token["\'\s]*[:=]["\'\s]*([a-zA-Z0-9]{40})'
            ],
            'ssh_keys': [
                r'-----BEGIN (RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----',
                r'ssh-rsa [A-Za-z0-9+/]+[=]{0,2}',
                r'ssh-ed25519 [A-Za-z0-9+/]+[=]{0,2}'
            ],
            'emails': [
                r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
            ],
            'urls': [
                r'https?://[^\s"\'<>]+',
                r'ftp://[^\s"\'<>]+',
                r'jdbc:[^\s"\'<>]+'
            ]
        }
        
        self.file_extensions = [
            '.py', '.js', '.php', '.rb', '.go', '.java', '.cs', '.cpp',
            '.c', '.h', '.hpp', '.txt', '.md', '.yml', '.yaml', '.json',
            '.xml', '.ini', '.cfg', '.conf', '.config', '.env', '.sh',
            '.bat', '.ps1', '.sql', '.properties'
        ]
        
        self.exclude_dirs = [
            '.git', '.svn', '.hg', '__pycache__', 'node_modules',
            '.vscode', '.idea', 'venv', 'env', '.env', 'build',
            'dist', 'target', 'bin', 'obj'
        ]
    
    def hunt(self, path='.', max_files=1000):
        """Hunt for secrets in the specified path"""
        results = {
            'timestamp': datetime.now().isoformat(),
            'path': os.path.abspath(path),
            'files_scanned': 0,
            'secrets_found': 0,
            'findings': []
        }
        
        # Validate path
        if not os.path.exists(path):
            raise ValueError(f"Path does not exist: {path}")
        
        # Scan files
        for file_path in self.get_files_to_scan(path, max_files):
            try:
                file_results = self.scan_file(file_path)
                if file_results:
                    results['findings'].extend(file_results)
                    results['secrets_found'] += len(file_results)
                results['files_scanned'] += 1
            except Exception as e:
                # Skip files that can't be read
                continue
        
        return results
    
    def get_files_to_scan(self, path, max_files):
        """Get list of files to scan"""
        files = []
        
        if os.path.isfile(path):
            return [path]
        
        for root, dirs, filenames in os.walk(path):
            # Skip excluded directories
            dirs[:] = [d for d in dirs if d not in self.exclude_dirs]
            
            for filename in filenames:
                if len(files) >= max_files:
                    break
                
                file_path = os.path.join(root, filename)
                
                # Check file extension
                if any(filename.lower().endswith(ext) for ext in self.file_extensions):
                    files.append(file_path)
                
                # Check specific filenames
                special_files = [
                    '.env', '.env.local', '.env.production', '.env.development',
                    'config.json', 'secrets.json', 'credentials.json',
                    'id_rsa', 'id_dsa', 'id_ed25519', 'known_hosts',
                    'authorized_keys', 'aws_credentials', 'gcloud.json'
                ]
                
                if filename.lower() in [f.lower() for f in special_files]:
                    files.append(file_path)
        
        return files[:max_files]
    
    def scan_file(self, file_path):
        """Scan a single file for secrets"""
        findings = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
            # Skip if file is too large (>1MB)
            if len(content) > 1024 * 1024:
                return findings
            
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                line_findings = self.scan_line(line, file_path, line_num)
                findings.extend(line_findings)
        
        except Exception:
            # Skip files that can't be read
            pass
        
        return findings
    
    def scan_line(self, line, file_path, line_num):
        """Scan a single line for secrets"""
        findings = []
        
        for category, patterns in self.patterns.items():
            for pattern in patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    # Extract the secret value
                    if match.groups():
                        secret_value = match.group(1)
                    else:
                        secret_value = match.group(0)
                    
                    # Skip if it looks like a placeholder or example
                    if self.is_placeholder(secret_value):
                        continue
                    
                    finding = {
                        'file': os.path.relpath(file_path),
                        'line': line_num,
                        'category': category,
                        'pattern': pattern,
                        'value': self.mask_secret(secret_value),
                        'full_value_hash': hashlib.sha256(secret_value.encode()).hexdigest()[:16],
                        'context': line.strip(),
                        'severity': self.get_severity(category)
                    }
                    
                    findings.append(finding)
        
        return findings
    
    def is_placeholder(self, value):
        """Check if value looks like a placeholder"""
        placeholders = [
            'your_api_key', 'your_password', 'your_token',
            'replace_me', 'change_me', 'todo', 'fixme',
            'example', 'sample', 'test', 'demo',
            'placeholder', 'dummy', 'fake',
            'xxxxxxxx', '********', '........',
            '12345', 'abcdef', 'qwerty'
        ]
        
        value_lower = value.lower()
        
        # Check against known placeholders
        if value_lower in placeholders:
            return True
        
        # Check if it contains placeholder-like words
        for placeholder in placeholders:
            if placeholder in value_lower:
                return True
        
        # Check for patterns like XXX, YYY, etc.
        if re.match(r'^[a-zA-Z]\1{2,}$', value):
            return True
        
        # Check for patterns like 123, 111, etc.
        if re.match(r'^\d\1{2,}$', value):
            return True
        
        return False
    
    def mask_secret(self, secret):
        """Mask secret value for display"""
        if len(secret) <= 4:
            return '*' * len(secret)
        elif len(secret) <= 8:
            return secret[:2] + '*' * (len(secret) - 2)
        else:
            return secret[:3] + '*' * (len(secret) - 6) + secret[-3:]
    
    def get_severity(self, category):
        """Get severity level for category"""
        severity_map = {
            'api_keys': 'High',
            'passwords': 'High',
            'tokens': 'High',
            'database': 'High',
            'aws': 'Critical',
            'github': 'High',
            'ssh_keys': 'High',
            'emails': 'Low',
            'urls': 'Medium'
        }
        
        return severity_map.get(category, 'Medium')
    
    def generate_report(self, results, output_file=None):
        """Generate a detailed report"""
        if output_file is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_file = f'reports/secret_hunt_report_{timestamp}.json'
        
        os.makedirs(os.path.dirname(output_file), exist_ok=True)
        
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        
        return output_file