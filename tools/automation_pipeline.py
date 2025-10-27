import json
import os
import subprocess
import threading
import time
from datetime import datetime
from tools.port_scanner import PortScanner
from tools.log_analyzer import LogAnalyzer
from tools.web_fuzzer import WebFuzzer
from tools.report_generator import ReportGenerator

class AutomationPipeline:
    """Automation pipeline for security scanning"""
    
    def __init__(self):
        self.results = {}
        self.start_time = None
        self.end_time = None
    
    def run(self, target, scan_options=None):
        """Run complete security scanning pipeline"""
        if scan_options is None:
            scan_options = {
                'port_scan': True,
                'web_fuzz': True,
                'log_analysis': True,
                'generate_report': True
            }
        
        self.start_time = datetime.now()
        
        pipeline_results = {
            'target': target,
            'start_time': self.start_time.isoformat(),
            'scan_options': scan_options,
            'results': {},
            'status': 'running'
        }
        
        try:
            # Step 1: Port Scanning
            if scan_options.get('port_scan', True):
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Starting port scan...")
                pipeline_results['results']['port_scan'] = self.run_port_scan(target)
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Port scan completed")
            
            # Step 2: Web Fuzzing (if web ports are found)
            if scan_options.get('web_fuzz', True):
                web_ports = self.get_web_ports(pipeline_results['results'].get('port_scan', {}))
                if web_ports:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] Starting web fuzzing...")
                    pipeline_results['results']['web_fuzz'] = self.run_web_fuzzing(target, web_ports)
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] Web fuzzing completed")
            
            # Step 3: Log Analysis
            if scan_options.get('log_analysis', True):
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Starting log analysis...")
                pipeline_results['results']['log_analysis'] = self.run_log_analysis()
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Log analysis completed")
            
            # Step 4: Generate Report
            if scan_options.get('generate_report', True):
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Generating report...")
                pipeline_results['results']['report'] = self.generate_comprehensive_report(pipeline_results)
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Report generated")
            
            pipeline_results['status'] = 'completed'
            
        except Exception as e:
            pipeline_results['status'] = 'error'
            pipeline_results['error'] = str(e)
        
        self.end_time = datetime.now()
        pipeline_results['end_time'] = self.end_time.isoformat()
        pipeline_results['duration'] = str(self.end_time - self.start_time)
        
        return pipeline_results
    
    def run_port_scan(self, target):
        """Run port scanning"""
        try:
            scanner = PortScanner()
            
            # Quick scan of common ports
            common_ports = "21,22,23,25,53,80,110,143,443,993,995,8080,8443"
            results = scanner.scan(target, common_ports)
            
            return results
            
        except Exception as e:
            return {
                'error': str(e),
                'target': target,
                'timestamp': datetime.now().isoformat()
            }
    
    def get_web_ports(self, port_scan_results):
        """Extract web ports from port scan results"""
        web_ports = []
        
        if 'open_ports' in port_scan_results:
            for port_info in port_scan_results['open_ports']:
                port = port_info['port']
                service = port_info.get('service', '').lower()
                
                # Common web ports
                if port in [80, 443, 8080, 8443, 8000, 8888, 3000] or 'http' in service:
                    web_ports.append(port)
        
        return web_ports
    
    def run_web_fuzzing(self, target, web_ports):
        """Run web fuzzing on discovered web ports"""
        fuzzing_results = {}
        
        for port in web_ports:
            try:
                # Determine protocol
                protocol = 'https' if port in [443, 8443] else 'http'
                target_url = f"{protocol}://{target}:{port}"
                
                fuzzer = WebFuzzer()
                
                # Fuzz directories
                dir_results = fuzzer.fuzz(target_url, 'directories', 'directories', max_threads=5)
                
                # Fuzz common files
                file_results = fuzzer.fuzz(target_url, 'files', 'files', max_threads=5)
                
                fuzzing_results[f"{protocol}_{port}"] = {
                    'url': target_url,
                    'directories': dir_results,
                    'files': file_results
                }
                
            except Exception as e:
                fuzzing_results[f"error_{port}"] = {
                    'error': str(e),
                    'port': port
                }
        
        return fuzzing_results
    
    def run_log_analysis(self):
        """Run log analysis on available logs"""
        log_results = {}
        
        log_files = [
            'logs/app.log',
            'logs/access.log',
            'logs/error.log'
        ]
        
        for log_file in log_files:
            if os.path.exists(log_file):
                try:
                    analyzer = LogAnalyzer()
                    results = analyzer.analyze(log_file, 'security')
                    log_results[os.path.basename(log_file)] = results
                    
                except Exception as e:
                    log_results[f"error_{os.path.basename(log_file)}"] = {
                        'error': str(e),
                        'file': log_file
                    }
        
        return log_results
    
    def generate_comprehensive_report(self, pipeline_results):
        """Generate comprehensive security report"""
        try:
            generator = ReportGenerator()
            
            # Prepare data for report
            report_data = {
                'pipeline_results': pipeline_results,
                'executive_summary': self.create_executive_summary(pipeline_results),
                'recommendations': self.create_recommendations(pipeline_results)
            }
            
            # Generate different report formats
            reports = {}
            
            # JSON report
            json_report = generator.generate_json_report(report_data)
            reports['json'] = json_report
            
            # HTML report
            html_report = generator.generate_html_report(report_data)
            reports['html'] = html_report
            
            return reports
            
        except Exception as e:
            return {
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def create_executive_summary(self, pipeline_results):
        """Create executive summary"""
        summary = {
            'target': pipeline_results.get('target', 'Unknown'),
            'scan_date': pipeline_results.get('start_time', 'Unknown'),
            'duration': pipeline_results.get('duration', 'Unknown'),
            'status': pipeline_results.get('status', 'Unknown'),
            'findings': {
                'open_ports': 0,
                'web_services': 0,
                'security_alerts': 0,
                'vulnerabilities': 0
            }
        }
        
        # Count findings
        results = pipeline_results.get('results', {})
        
        # Port scan findings
        port_scan = results.get('port_scan', {})
        if 'open_ports' in port_scan:
            summary['findings']['open_ports'] = len(port_scan['open_ports'])
        
        # Web fuzzing findings
        web_fuzz = results.get('web_fuzz', {})
        for service_results in web_fuzz.values():
            if isinstance(service_results, dict) and 'url' in service_results:
                summary['findings']['web_services'] += 1
        
        # Log analysis findings
        log_analysis = results.get('log_analysis', {})
        for log_results in log_analysis.values():
            if isinstance(log_results, dict) and 'alerts' in log_results:
                summary['findings']['security_alerts'] += len(log_results['alerts'])
        
        return summary
    
    def create_recommendations(self, pipeline_results):
        """Create security recommendations"""
        recommendations = []
        
        results = pipeline_results.get('results', {})
        
        # Port scan recommendations
        port_scan = results.get('port_scan', {})
        if 'open_ports' in port_scan:
            open_ports = port_scan['open_ports']
            if len(open_ports) > 10:
                recommendations.append({
                    'category': 'Network Security',
                    'priority': 'High',
                    'finding': f'{len(open_ports)} open ports detected',
                    'recommendation': 'Review and close unnecessary open ports. Implement firewall rules.'
                })
            
            # Check for risky services
            risky_ports = [21, 23, 135, 139, 445]
            for port_info in open_ports:
                if port_info['port'] in risky_ports:
                    recommendations.append({
                        'category': 'Network Security',
                        'priority': 'High',
                        'finding': f'Risky service on port {port_info["port"]}',
                        'recommendation': f'Consider disabling or securing {port_info.get("service", "service")} on port {port_info["port"]}'
                    })
        
        # Log analysis recommendations
        log_analysis = results.get('log_analysis', {})
        for log_name, log_results in log_analysis.items():
            if isinstance(log_results, dict) and 'alerts' in log_results:
                for alert in log_results['alerts']:
                    recommendations.append({
                        'category': 'Security Monitoring',
                        'priority': alert.get('severity', 'Medium'),
                        'finding': alert.get('type', 'Security Alert'),
                        'recommendation': f'Investigate and address {alert.get("description", "security issue")}'
                    })
        
        # General recommendations
        recommendations.extend([
            {
                'category': 'General Security',
                'priority': 'Medium',
                'finding': 'Security scanning completed',
                'recommendation': 'Implement regular security scans and monitoring'
            },
            {
                'category': 'Incident Response',
                'priority': 'Medium',
                'finding': 'Security assessment performed',
                'recommendation': 'Develop and test incident response procedures'
            }
        ])
        
        return recommendations
    
    def schedule_scan(self, target, interval_hours=24):
        """Schedule recurring scans"""
        def scheduled_scan():
            while True:
                try:
                    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Starting scheduled scan for {target}")
                    results = self.run(target)
                    
                    # Save results
                    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                    output_file = f'reports/scheduled_scan_{timestamp}.json'
                    os.makedirs('reports', exist_ok=True)
                    
                    with open(output_file, 'w') as f:
                        json.dump(results, f, indent=2)
                    
                    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Scheduled scan completed. Results saved to {output_file}")
                    
                except Exception as e:
                    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Scheduled scan error: {str(e)}")
                
                # Wait for next scan
                time.sleep(interval_hours * 3600)
        
        # Start scheduled scanning in background thread
        thread = threading.Thread(target=scheduled_scan, daemon=True)
        thread.start()
        
        return f"Scheduled scanning started for {target} (every {interval_hours} hours)"