import requests
import threading
import time
from urllib.parse import urljoin, urlparse
from datetime import datetime
import json
import os

class WebFuzzer:
    """Web application fuzzer for educational security testing"""
    
    def __init__(self):
        self.wordlists = {
            'common': [
                'admin', 'login', 'test', 'backup', 'config', 'api',
                'index', 'home', 'dashboard', 'panel', 'control',
                'user', 'users', 'account', 'profile', 'settings',
                'upload', 'download', 'files', 'docs', 'images',
                'css', 'js', 'scripts', 'assets', 'static',
                'robots.txt', 'sitemap.xml', '.htaccess', 'web.config'
            ],
            'directories': [
                'admin', 'administrator', 'wp-admin', 'phpmyadmin',
                'mysql', 'database', 'db', 'backup', 'backups',
                'test', 'testing', 'dev', 'development', 'staging',
                'api', 'v1', 'v2', 'rest', 'soap', 'graphql',
                'uploads', 'files', 'documents', 'images', 'media',
                'includes', 'lib', 'libraries', 'vendor', 'node_modules',
                'config', 'configuration', 'settings', 'conf'
            ],
            'files': [
                'index.html', 'index.php', 'default.html', 'home.html',
                'login.php', 'admin.php', 'config.php', 'database.php',
                'connect.php', 'connection.php', 'settings.php',
                'backup.sql', 'dump.sql', 'database.sql',
                '.env', '.env.local', '.git/config', '.svn/entries',
                'web.config', '.htaccess', 'robots.txt', 'sitemap.xml',
                'readme.txt', 'changelog.txt', 'license.txt'
            ],
            'parameters': [
                'id', 'user', 'username', 'email', 'password', 'pass',
                'token', 'key', 'api_key', 'access_token', 'auth',
                'session', 'sid', 'sessid', 'csrf', 'xsrf',
                'file', 'path', 'url', 'redirect', 'return',
                'page', 'view', 'action', 'cmd', 'command',
                'query', 'search', 'q', 'term', 'keyword'
            ]
        }
        
        self.headers = {
            'User-Agent': 'SecurityTester/1.0 (Educational Purpose)',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        }
    
    def fuzz(self, target_url, wordlist='common', fuzz_type='directories', max_threads=10):
        """Fuzz a target URL"""
        # Validate target URL
        if not self.is_target_allowed(target_url):
            raise ValueError("Target not allowed. Only localhost and authorized targets permitted.")
        
        results = {
            'target': target_url,
            'timestamp': datetime.now().isoformat(),
            'fuzz_type': fuzz_type,
            'wordlist': wordlist,
            'total_requests': 0,
            'found_urls': [],
            'errors': []
        }
        
        # Get wordlist
        words = self.get_wordlist(wordlist, fuzz_type)
        results['total_requests'] = len(words)
        
        # Perform fuzzing
        if fuzz_type == 'directories':
            results = self.fuzz_directories(target_url, words, results, max_threads)
        elif fuzz_type == 'files':
            results = self.fuzz_files(target_url, words, results, max_threads)
        elif fuzz_type == 'parameters':
            results = self.fuzz_parameters(target_url, words, results, max_threads)
        else:
            raise ValueError(f"Unknown fuzz type: {fuzz_type}")
        
        return results
    
    def is_target_allowed(self, url):
        """Check if target URL is allowed for fuzzing"""
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        if not hostname:
            return False
        
        allowed_hosts = [
            'localhost', '127.0.0.1', '::1'
        ]
        
        # Allow local network
        if (hostname.startswith('192.168.') or 
            hostname.startswith('10.') or 
            hostname.startswith('172.')):
            return True
        
        return hostname in allowed_hosts
    
    def get_wordlist(self, wordlist_name, fuzz_type):
        """Get wordlist for fuzzing"""
        if wordlist_name in self.wordlists:
            return self.wordlists[wordlist_name]
        elif fuzz_type in self.wordlists:
            return self.wordlists[fuzz_type]
        else:
            return self.wordlists['common']
    
    def fuzz_directories(self, target_url, words, results, max_threads):
        """Fuzz directories"""
        def check_directory(word):
            try:
                # Ensure target_url ends with /
                base_url = target_url.rstrip('/') + '/'
                test_url = urljoin(base_url, word + '/')
                
                response = requests.get(
                    test_url, 
                    headers=self.headers, 
                    timeout=5, 
                    allow_redirects=False
                )
                
                if response.status_code in [200, 301, 302, 403]:
                    finding = {
                        'url': test_url,
                        'status_code': response.status_code,
                        'content_length': len(response.content),
                        'word': word,
                        'type': 'directory'
                    }
                    results['found_urls'].append(finding)
                    
            except Exception as e:
                results['errors'].append({
                    'word': word,
                    'error': str(e)
                })
        
        # Use threading for faster fuzzing
        threads = []
        for word in words:
            if len(threads) >= max_threads:
                # Wait for threads to complete
                for t in threads:
                    t.join()
                threads = []
            
            thread = threading.Thread(target=check_directory, args=(word,))
            thread.start()
            threads.append(thread)
            
            # Small delay to avoid overwhelming the server
            time.sleep(0.1)
        
        # Wait for remaining threads
        for t in threads:
            t.join()
        
        return results
    
    def fuzz_files(self, target_url, words, results, max_threads):
        """Fuzz files"""
        def check_file(word):
            try:
                base_url = target_url.rstrip('/')
                test_url = urljoin(base_url + '/', word)
                
                response = requests.get(
                    test_url, 
                    headers=self.headers, 
                    timeout=5, 
                    allow_redirects=False
                )
                
                if response.status_code in [200, 301, 302]:
                    finding = {
                        'url': test_url,
                        'status_code': response.status_code,
                        'content_length': len(response.content),
                        'word': word,
                        'type': 'file'
                    }
                    results['found_urls'].append(finding)
                    
            except Exception as e:
                results['errors'].append({
                    'word': word,
                    'error': str(e)
                })
        
        # Use threading for faster fuzzing
        threads = []
        for word in words:
            if len(threads) >= max_threads:
                for t in threads:
                    t.join()
                threads = []
            
            thread = threading.Thread(target=check_file, args=(word,))
            thread.start()
            threads.append(thread)
            time.sleep(0.1)
        
        for t in threads:
            t.join()
        
        return results
    
    def fuzz_parameters(self, target_url, words, results, max_threads):
        """Fuzz GET parameters"""
        def check_parameter(word):
            try:
                # Test with different values
                test_values = ['1', 'test', '../', 'admin', '\'', '"']
                
                for value in test_values:
                    params = {word: value}
                    
                    response = requests.get(
                        target_url, 
                        params=params,
                        headers=self.headers, 
                        timeout=5, 
                        allow_redirects=False
                    )
                    
                    # Look for different responses that might indicate the parameter is valid
                    if (response.status_code == 200 and 
                        ('error' in response.text.lower() or 
                         'invalid' in response.text.lower() or
                         'missing' in response.text.lower())):
                        
                        finding = {
                            'url': response.url,
                            'parameter': word,
                            'test_value': value,
                            'status_code': response.status_code,
                            'content_length': len(response.content),
                            'type': 'parameter'
                        }
                        results['found_urls'].append(finding)
                        break
                    
            except Exception as e:
                results['errors'].append({
                    'word': word,
                    'error': str(e)
                })
        
        # Use threading for faster fuzzing
        threads = []
        for word in words:
            if len(threads) >= max_threads:
                for t in threads:
                    t.join()
                threads = []
            
            thread = threading.Thread(target=check_parameter, args=(word,))
            thread.start()
            threads.append(thread)
            time.sleep(0.2)  # Slower for parameter testing
        
        for t in threads:
            t.join()
        
        return results
    
    def test_common_vulnerabilities(self, target_url):
        """Test for common web vulnerabilities"""
        results = {
            'target': target_url,
            'timestamp': datetime.now().isoformat(),
            'vulnerabilities': []
        }
        
        # SQL Injection test
        sql_payloads = ["'", "1' OR '1'='1", "'; DROP TABLE users--"]
        for payload in sql_payloads:
            try:
                response = requests.get(
                    target_url,
                    params={'id': payload},
                    timeout=5
                )
                
                if ('sql' in response.text.lower() or 
                    'mysql' in response.text.lower() or
                    'error' in response.text.lower()):
                    results['vulnerabilities'].append({
                        'type': 'SQL Injection',
                        'payload': payload,
                        'evidence': 'SQL error in response'
                    })
                    break
            except:
                pass
        
        # XSS test
        xss_payloads = ["<script>alert('XSS')</script>", "javascript:alert('XSS')"]
        for payload in xss_payloads:
            try:
                response = requests.get(
                    target_url,
                    params={'q': payload},
                    timeout=5
                )
                
                if payload in response.text:
                    results['vulnerabilities'].append({
                        'type': 'XSS',
                        'payload': payload,
                        'evidence': 'Payload reflected in response'
                    })
                    break
            except:
                pass
        
        return results