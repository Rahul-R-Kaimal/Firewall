#!/usr/bin/env python3
"""
Firewall Log Analyzer
====================

Advanced log analysis tool for the firewall system.
Provides statistical analysis, threat detection, and reporting capabilities.
"""

import re
import json
import sqlite3
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import matplotlib.pyplot as plt
import pandas as pd
import ipaddress
from typing import Dict, List, Tuple, Optional
import argparse
import os


class LogAnalyzer:
    def __init__(self, db_file='firewall_analysis.db'):
        self.db_file = db_file
        self.init_database()
        
    def init_database(self):
        """Initialize SQLite database for analysis results"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS log_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                log_type TEXT,
                source_ip TEXT,
                dest_ip TEXT,
                source_port INTEGER,
                dest_port INTEGER,
                protocol TEXT,
                action TEXT,
                reason TEXT,
                raw_entry TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                threat_type TEXT,
                source_ip TEXT,
                severity INTEGER,
                frequency INTEGER,
                first_seen DATETIME,
                last_seen DATETIME,
                description TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                total_packets INTEGER,
                blocked_packets INTEGER,
                allowed_packets INTEGER,
                unique_sources INTEGER,
                unique_destinations INTEGER,
                top_protocols TEXT,
                peak_hour INTEGER
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def parse_log_entry(self, log_line: str) -> Optional[Dict]:
        """Parse a single log entry and extract structured data"""
        try:
            # Extract timestamp
            timestamp_match = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', log_line)
            if not timestamp_match:
                return None
            
            timestamp = datetime.strptime(timestamp_match.group(1), '%Y-%m-%d %H:%M:%S')
            
            # Determine log type and action
            if '[BLOCKED]' in log_line or 'Blocked:' in log_line:
                action = 'BLOCKED'
                log_type = 'security'
            elif '[ALLOWED]' in log_line or 'Allowed:' in log_line:
                action = 'ALLOWED'
                log_type = 'traffic'
            else:
                action = 'UNKNOWN'
                log_type = 'other'
            
            # Extract IP addresses
            ip_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
            ips = re.findall(ip_pattern, log_line)
            source_ip = ips[0] if len(ips) > 0 else None
            dest_ip = ips[1] if len(ips) > 1 else None
            
            # Extract ports
            port_pattern = r':(\d+)'
            ports = re.findall(port_pattern, log_line)
            source_port = int(ports[0]) if len(ports) > 0 else None
            dest_port = int(ports[1]) if len(ports) > 1 else None
            
            # Extract protocol
            protocol = None
            if '[TCP]' in log_line:
                protocol = 'TCP'
            elif '[UDP]' in log_line:
                protocol = 'UDP'
            elif '[ICMP]' in log_line:
                protocol = 'ICMP'
            
            # Extract reason for blocking
            reason = None
            if 'DDoS' in log_line:
                reason = 'DDOS_ATTACK'
            elif 'Port Scan' in log_line:
                reason = 'PORT_SCAN'
            elif 'Invalid TCP Session' in log_line:
                reason = 'INVALID_SESSION'
            elif 'Blocked IP' in log_line:
                reason = 'BLOCKED_IP'
            elif 'Blocked Port' in log_line:
                reason = 'BLOCKED_PORT'
            elif 'Blocked Country' in log_line:
                reason = 'GEOIP_BLOCK'
            
            return {
                'timestamp': timestamp,
                'log_type': log_type,
                'source_ip': source_ip,
                'dest_ip': dest_ip,
                'source_port': source_port,
                'dest_port': dest_port,
                'protocol': protocol,
                'action': action,
                'reason': reason,
                'raw_entry': log_line.strip()
            }
            
        except Exception as e:
            print(f"Error parsing log entry: {e}")
            return None
    
    def import_logs(self, log_files: List[str]):
        """Import and parse log files into database"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        total_entries = 0
        
        for log_file in log_files:
            if not os.path.exists(log_file):
                print(f"Log file not found: {log_file}")
                continue
                
            print(f"Processing {log_file}...")
            
            with open(log_file, 'r') as f:
                for line in f:
                    entry = self.parse_log_entry(line)
                    if entry:
                        cursor.execute('''
                            INSERT INTO log_entries 
                            (timestamp, log_type, source_ip, dest_ip, source_port, 
                             dest_port, protocol, action, reason, raw_entry)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''', (
                            entry['timestamp'],
                            entry['log_type'],
                            entry['source_ip'],
                            entry['dest_ip'],
                            entry['source_port'],
                            entry['dest_port'],
                            entry['protocol'],
                            entry['action'],
                            entry['reason'],
                            entry['raw_entry']
                        ))
                        total_entries += 1
        
        conn.commit()
        conn.close()
        
        print(f"Imported {total_entries} log entries")
        return total_entries
    
    def analyze_traffic_patterns(self, hours: int = 24) -> Dict:
        """Analyze traffic patterns over specified time period"""
        conn = sqlite3.connect(self.db_file)
        
        since_time = datetime.now() - timedelta(hours=hours)
        
        # Basic statistics
        query = '''
            SELECT 
                COUNT(*) as total_packets,
                SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_packets,
                SUM(CASE WHEN action = 'ALLOWED' THEN 1 ELSE 0 END) as allowed_packets,
                COUNT(DISTINCT source_ip) as unique_sources,
                COUNT(DISTINCT dest_ip) as unique_destinations
            FROM log_entries 
            WHERE timestamp > ?
        '''
        
        cursor = conn.cursor()
        cursor.execute(query, (since_time,))
        stats = cursor.fetchone()
        
        # Protocol distribution
        cursor.execute('''
            SELECT protocol, COUNT(*) as count 
            FROM log_entries 
            WHERE timestamp > ? AND protocol IS NOT NULL
            GROUP BY protocol 
            ORDER BY count DESC
        ''', (since_time,))
        protocols = dict(cursor.fetchall())
        
        # Hourly distribution
        cursor.execute('''
            SELECT strftime('%H', timestamp) as hour, COUNT(*) as count
            FROM log_entries 
            WHERE timestamp > ?
            GROUP BY hour 
            ORDER BY hour
        ''', (since_time,))
        hourly_dist = dict(cursor.fetchall())
        
        # Top source IPs
        cursor.execute('''
            SELECT source_ip, COUNT(*) as count
            FROM log_entries 
            WHERE timestamp > ? AND source_ip IS NOT NULL
            GROUP BY source_ip 
            ORDER BY count DESC 
            LIMIT 10
        ''', (since_time,))
        top_sources = cursor.fetchall()
        
        # Top destination ports
        cursor.execute('''
            SELECT dest_port, COUNT(*) as count
            FROM log_entries 
            WHERE timestamp > ? AND dest_port IS NOT NULL
            GROUP BY dest_port 
            ORDER BY count DESC 
            LIMIT 10
        ''', (since_time,))
        top_ports = cursor.fetchall()
        
        conn.close()
        
        return {
            'total_packets': stats[0] or 0,
            'blocked_packets': stats[1] or 0,
            'allowed_packets': stats[2] or 0,
            'unique_sources': stats[3] or 0,
            'unique_destinations': stats[4] or 0,
            'protocols': protocols,
            'hourly_distribution': hourly_dist,
            'top_sources': top_sources,
            'top_ports': top_ports,
            'block_rate': (stats[1] / stats[0] * 100) if stats[0] > 0 else 0
        }
    
    def detect_threats(self, hours: int = 24) -> List[Dict]:
        """Detect potential threats and suspicious activities"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        since_time = datetime.now() - timedelta(hours=hours)
        threats = []
        
        # DDoS attacks
        cursor.execute('''
            SELECT source_ip, COUNT(*) as frequency,
                   MIN(timestamp) as first_seen,
                   MAX(timestamp) as last_seen
            FROM log_entries 
            WHERE timestamp > ? AND reason = 'DDOS_ATTACK'
            GROUP BY source_ip
            HAVING frequency > 5
            ORDER BY frequency DESC
        ''', (since_time,))
        
        for row in cursor.fetchall():
            threats.append({
                'type': 'DDoS Attack',
                'source_ip': row[0],
                'severity': min(10, row[1] // 10),  # Scale 1-10
                'frequency': row[1],
                'first_seen': row[2],
                'last_seen': row[3],
                'description': f'DDoS attack detected from {row[0]} with {row[1]} attempts'
            })
        
        # Port scanning
        cursor.execute('''
            SELECT source_ip, COUNT(DISTINCT dest_port) as unique_ports,
                   COUNT(*) as total_attempts,
                   MIN(timestamp) as first_seen,
                   MAX(timestamp) as last_seen
            FROM log_entries 
            WHERE timestamp > ? AND reason = 'PORT_SCAN'
            GROUP BY source_ip
            HAVING unique_ports > 5
            ORDER BY unique_ports DESC
        ''', (since_time,))
        
        for row in cursor.fetchall():
            threats.append({
                'type': 'Port Scan',
                'source_ip': row[0],
                'severity': min(10, row[1] // 5),  # Scale 1-10
                'frequency': row[2],
                'first_seen': row[3],
                'last_seen': row[4],
                'description': f'Port scan from {row[0]} targeting {row[1]} unique ports'
            })
        
        # Suspicious high-frequency sources
        cursor.execute('''
            SELECT source_ip, COUNT(*) as frequency,
                   COUNT(DISTINCT dest_ip) as unique_targets,
                   MIN(timestamp) as first_seen,
                   MAX(timestamp) as last_seen
            FROM log_entries 
            WHERE timestamp > ? AND action = 'BLOCKED'
            GROUP BY source_ip
            HAVING frequency > 100
            ORDER BY frequency DESC
        ''', (since_time,))
        
        for row in cursor.fetchall():
            threats.append({
                'type': 'High Frequency Attack',
                'source_ip': row[0],
                'severity': min(10, row[1] // 50),  # Scale 1-10
                'frequency': row[1],
                'first_seen': row[3],
                'last_seen': row[4],
                'description': f'High frequency attacks from {row[0]} ({row[1]} blocked attempts)'
            })
        
        conn.close()
        
        # Store threats in database
        self.store_threats(threats)
        
        return threats
    
    def store_threats(self, threats: List[Dict]):
        """Store detected threats in database"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        for threat in threats:
            cursor.execute('''
                INSERT OR REPLACE INTO threat_analysis
                (threat_type, source_ip, severity, frequency, first_seen, last_seen, description)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                threat['type'],
                threat['source_ip'],
                threat['severity'],
                threat['frequency'],
                threat['first_seen'],
                threat['last_seen'],
                threat['description']
            ))
        
        conn.commit()
        conn.close()
    
    def generate_report(self, hours: int = 24, output_file: str = None) -> str:
        """Generate comprehensive security report"""
        traffic_stats = self.analyze_traffic_patterns(hours)
        threats = self.detect_threats(hours)
        
        report = f"""
FIREWALL SECURITY ANALYSIS REPORT
=================================
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Analysis Period: Last {hours} hours

TRAFFIC SUMMARY
---------------
Total Packets: {traffic_stats['total_packets']:,}
Blocked Packets: {traffic_stats['blocked_packets']:,} ({traffic_stats['block_rate']:.2f}%)
Allowed Packets: {traffic_stats['allowed_packets']:,}
Unique Source IPs: {traffic_stats['unique_sources']:,}
Unique Destination IPs: {traffic_stats['unique_destinations']:,}

PROTOCOL DISTRIBUTION
--------------------
"""
        
        for protocol, count in traffic_stats['protocols'].items():
            percentage = (count / traffic_stats['total_packets'] * 100) if traffic_stats['total_packets'] > 0 else 0
            report += f"{protocol}: {count:,} ({percentage:.1f}%)\n"
        
        report += f"""
TOP SOURCE IPs (Most Active)
----------------------------
"""
        for ip, count in traffic_stats['top_sources'][:5]:
            report += f"{ip}: {count:,} packets\n"
        
        report += f"""
TOP DESTINATION PORTS
--------------------
"""
        for port, count in traffic_stats['top_ports'][:5]:
            report += f"Port {port}: {count:,} connections\n"
        
        report += f"""
THREAT ANALYSIS
---------------
Total Threats Detected: {len(threats)}

"""
        
        # Group threats by severity
        high_threats = [t for t in threats if t['severity'] >= 7]
        medium_threats = [t for t in threats if 4 <= t['severity'] < 7]
        low_threats = [t for t in threats if t['severity'] < 4]
        
        if high_threats:
            report += "HIGH SEVERITY THREATS:\n"
            for threat in high_threats:
                report += f"- {threat['description']} (Severity: {threat['severity']}/10)\n"
            report += "\n"
        
        if medium_threats:
            report += "MEDIUM SEVERITY THREATS:\n"
            for threat in medium_threats:
                report += f"- {threat['description']} (Severity: {threat['severity']}/10)\n"
            report += "\n"
        
        if low_threats:
            report += "LOW SEVERITY THREATS:\n"
            for threat in low_threats:
                report += f"- {threat['description']} (Severity: {threat['severity']}/10)\n"
            report += "\n"
        
        report += f"""
RECOMMENDATIONS
---------------
"""
        
        if traffic_stats['block_rate'] > 50:
            report += "- High block rate detected. Consider reviewing firewall rules for false positives.\n"
        
        if len(high_threats) > 0:
            report += "- Immediate action required for high severity threats.\n"
            report += "- Consider implementing additional blocking rules for persistent attackers.\n"
        
        if traffic_stats['unique_sources'] > 1000:
            report += "- High number of unique sources. Monitor for distributed attacks.\n"
        
        report += "- Regular log analysis and rule updates recommended.\n"
        report += "- Consider implementing rate limiting for high-traffic sources.\n"
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            print(f"Report saved to {output_file}")
        
        return report
    
    def create_visualizations(self, hours: int = 24, output_dir: str = 'reports'):
        """Create visualization charts for analysis"""
        os.makedirs(output_dir, exist_ok=True)
        
        traffic_stats = self.analyze_traffic_patterns(hours)
        
        # Traffic distribution pie chart
        plt.figure(figsize=(10, 6))
        
        plt.subplot(2, 2, 1)
        labels = ['Blocked', 'Allowed']
        sizes = [traffic_stats['blocked_packets'], traffic_stats['allowed_packets']]
        colors = ['#ff6b6b', '#4ecdc4']
        plt.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%', startangle=90)
        plt.title('Traffic Distribution')
        
        # Protocol distribution
        plt.subplot(2, 2, 2)
        protocols = list(traffic_stats['protocols'].keys())
        counts = list(traffic_stats['protocols'].values())
        plt.bar(protocols, counts, color='#45b7d1')
        plt.title('Protocol Distribution')
        plt.xlabel('Protocol')
        plt.ylabel('Packet Count')
        
        # Hourly traffic pattern
        plt.subplot(2, 2, 3)
        hours_list = list(range(24))
        traffic_counts = [traffic_stats['hourly_distribution'].get(str(h).zfill(2), 0) for h in hours_list]
        plt.plot(hours_list, traffic_counts, marker='o', color='#f39c12')
        plt.title('Hourly Traffic Pattern')
        plt.xlabel('Hour of Day')
        plt.ylabel('Packet Count')
        plt.grid(True, alpha=0.3)
        
        # Top source IPs
        plt.subplot(2, 2, 4)
        if traffic_stats['top_sources']:
            ips = [ip[:15] + '...' if len(ip) > 15 else ip for ip, _ in traffic_stats['top_sources'][:5]]
            counts = [count for _, count in traffic_stats['top_sources'][:5]]
            plt.barh(ips, counts, color='#e74c3c')
            plt.title('Top Source IPs')
            plt.xlabel('Packet Count')
        
        plt.tight_layout()
        plt.savefig(os.path.join(output_dir, 'traffic_analysis.png'), dpi=300, bbox_inches='tight')
        plt.close()
        
        print(f"Visualizations saved to {output_dir}/traffic_analysis.png")


def main():
    parser = argparse.ArgumentParser(description='Firewall Log Analyzer')
    parser.add_argument('--import-logs', nargs='+', help='Log files to import')
    parser.add_argument('--analyze', type=int, default=24, help='Analyze last N hours (default: 24)')
    parser.add_argument('--report', help='Generate report and save to file')
    parser.add_argument('--visualize', action='store_true', help='Create visualization charts')
    parser.add_argument('--threats-only', action='store_true', help='Show only threat analysis')
    
    args = parser.parse_args()
    
    analyzer = LogAnalyzer()
    
    if args.import_logs:
        analyzer.import_logs(args.import_logs)
    
    if args.threats_only:
        threats = analyzer.detect_threats(args.analyze)
        print(f"\nDetected {len(threats)} threats in the last {args.analyze} hours:")
        for threat in threats:
            print(f"- {threat['description']} (Severity: {threat['severity']}/10)")
    else:
        # Generate full analysis
        if args.report:
            report = analyzer.generate_report(args.analyze, args.report)
        else:
            report = analyzer.generate_report(args.analyze)
            print(report)
    
    if args.visualize:
        analyzer.create_visualizations(args.analyze)


if __name__ == "__main__":
    main()
