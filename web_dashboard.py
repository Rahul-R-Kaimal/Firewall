#!/usr/bin/env python3
"""
Firewall Web Dashboard
=====================

A web-based dashboard for monitoring and managing the advanced firewall.
Provides real-time statistics, log viewing, and configuration management.
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for
import json
import os
import threading
import time
from datetime import datetime, timedelta
import sqlite3
import subprocess
import psutil
import signal

app = Flask(__name__)

class FirewallDashboard:
    def __init__(self):
        self.config_file = 'firewall_config.json'
        self.db_file = 'firewall_stats.db'
        # Cache for optimized log parsing
        self.log_cache = {
            'blocked_packets_count': 0,
            'allowed_packets_count': 0,
            'blocked_packets_size': 0,
            'allowed_packets_size': 0,
            'security_events_size': 0,
            'last_update': 0
        }
        # API response cache for requests
        self.api_cache = {
            'stats': None,
            'stats_timestamp': 0,
            'cache_duration': 0.5  # Cache for 500ms to handle multiple requests efficiently
        }
        self.init_database()
        self.stats_thread = threading.Thread(target=self.collect_stats, daemon=True)
        self.stats_thread.start()
    
    def init_database(self):
        """Initialize SQLite database for statistics"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS firewall_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                total_packets INTEGER,
                blocked_packets INTEGER,
                allowed_packets INTEGER,
                ddos_attacks INTEGER,
                port_scans INTEGER,
                active_connections INTEGER,
                cpu_usage REAL,
                memory_usage REAL
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE,
                reason TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                unblock_time DATETIME
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT,
                source_ip TEXT,
                description TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def collect_stats(self):
        """Collect system and firewall statistics"""
        while True:
            try:
                # Get system stats (non-blocking for high frequency updates)
                cpu_usage = psutil.cpu_percent(interval=None)
                memory_usage = psutil.virtual_memory().percent
                
                # Parse log files for firewall stats
                stats = self.parse_log_files()
                
                # Store in database (batch inserts every 10 updates for performance)
                if not hasattr(self, 'stats_buffer'):
                    self.stats_buffer = []
                
                self.stats_buffer.append((
                    stats.get('total_packets', 0),
                    stats.get('blocked_packets', 0),
                    stats.get('allowed_packets', 0),
                    stats.get('ddos_attacks', 0),
                    stats.get('port_scans', 0),
                    stats.get('active_connections', 0),
                    cpu_usage,
                    memory_usage
                ))
                
                # Batch insert every 5 records for 1-second updates
                if len(self.stats_buffer) >= 5:
                    conn = sqlite3.connect(self.db_file)
                    cursor = conn.cursor()
                    
                    cursor.executemany('''
                        INSERT INTO firewall_stats 
                        (total_packets, blocked_packets, allowed_packets, ddos_attacks, 
                         port_scans, active_connections, cpu_usage, memory_usage)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ''', self.stats_buffer)
                    
                    conn.commit()
                    conn.close()
                    self.stats_buffer = []
                
                time.sleep(1.0)  # Collect stats every 1 second
                
            except Exception as e:
                print(f"Error collecting stats: {e}")
                time.sleep(1.0)
    
    def parse_log_files(self):
        """Parse log files to extract statistics with caching for performance"""
        stats = {
            'total_packets': 0,
            'blocked_packets': 0,
            'allowed_packets': 0,
            'ddos_attacks': 0,
            'port_scans': 0,
            'active_connections': 0
        }
        
        try:
            current_time = time.time()
            
            # Check blocked packets
            if os.path.exists('blocked_packets.log'):
                file_stat = os.stat('blocked_packets.log')
                if file_stat.st_size != self.log_cache['blocked_packets_size']:
                    # File changed, recount
                    with open('blocked_packets.log', 'r') as f:
                        count = sum(1 for line in f)
                    self.log_cache['blocked_packets_count'] = count
                    self.log_cache['blocked_packets_size'] = file_stat.st_size
                stats['blocked_packets'] = self.log_cache['blocked_packets_count']
            
            # Check allowed packets
            if os.path.exists('allowed_packets.log'):
                file_stat = os.stat('allowed_packets.log')
                if file_stat.st_size != self.log_cache['allowed_packets_size']:
                    # File changed, recount
                    with open('allowed_packets.log', 'r') as f:
                        count = sum(1 for line in f)
                    self.log_cache['allowed_packets_count'] = count
                    self.log_cache['allowed_packets_size'] = file_stat.st_size
                stats['allowed_packets'] = self.log_cache['allowed_packets_count']
            
            # Check security events (only reparse if file changed)
            if os.path.exists('security_events.log'):
                file_stat = os.stat('security_events.log')
                if file_stat.st_size != self.log_cache['security_events_size']:
                    # File changed, reparse
                    ddos_count = 0
                    port_scan_count = 0
                    with open('security_events.log', 'r') as f:
                        for line in f:
                            if 'DDoS' in line:
                                ddos_count += 1
                            elif 'Port Scan' in line:
                                port_scan_count += 1
                    stats['ddos_attacks'] = ddos_count
                    stats['port_scans'] = port_scan_count
                    self.log_cache['security_events_size'] = file_stat.st_size
                    # Store in cache for next time
                    self.log_cache['ddos_attacks'] = ddos_count
                    self.log_cache['port_scans'] = port_scan_count
                else:
                    # Use cached values
                    stats['ddos_attacks'] = self.log_cache.get('ddos_attacks', 0)
                    stats['port_scans'] = self.log_cache.get('port_scans', 0)
            
            stats['total_packets'] = stats['blocked_packets'] + stats['allowed_packets']
            self.log_cache['last_update'] = current_time
            
        except Exception as e:
            print(f"Error parsing log files: {e}")
        
        return stats
    
    def load_config(self):
        """Load firewall configuration"""
        try:
            with open(self.config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            return {}
    
    def save_config(self, config):
        """Save firewall configuration"""
        with open(self.config_file, 'w') as f:
            json.dump(config, f, indent=4)
    
    def get_recent_logs(self, log_type, limit=100):
        """Get recent log entries"""
        log_files = {
            'blocked': 'blocked_packets.log',
            'allowed': 'allowed_packets.log',
            'security': 'security_events.log'
        }
        
        log_file = log_files.get(log_type)
        if not log_file or not os.path.exists(log_file):
            return []
        
        try:
            with open(log_file, 'r') as f:
                lines = f.readlines()
                return lines[-limit:] if len(lines) > limit else lines
        except Exception as e:
            print(f"Error reading log file: {e}")
            return []
    
    def get_stats_history(self, hours=24):
        """Get statistics history from database"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        since_time = datetime.now() - timedelta(hours=hours)
        
        cursor.execute('''
            SELECT timestamp, total_packets, blocked_packets, allowed_packets,
                   ddos_attacks, port_scans, cpu_usage, memory_usage
            FROM firewall_stats
            WHERE timestamp > ?
            ORDER BY timestamp DESC
        ''', (since_time,))
        
        results = cursor.fetchall()
        conn.close()
        
        return results

dashboard = FirewallDashboard()

@app.route('/')
def index():
    """Main dashboard page"""
    stats = dashboard.parse_log_files()
    config = dashboard.load_config()
    
    # Get system info
    system_info = {
        'cpu_usage': psutil.cpu_percent(),
        'memory_usage': psutil.virtual_memory().percent,
        'disk_usage': psutil.disk_usage('/').percent,
        'uptime': str(timedelta(seconds=int(time.time() - psutil.boot_time())))
    }
    
    return render_template('dashboard.html', 
                         stats=stats, 
                         config=config, 
                         system_info=system_info,
                         current_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S'))

@app.route('/api/stats')
def api_stats():
    """API endpoint for real-time statistics with caching"""
    current_time = time.time()
    
    # Check if we have cached data that's still valid
    if (dashboard.api_cache['stats'] is not None and 
        current_time - dashboard.api_cache['stats_timestamp'] < dashboard.api_cache['cache_duration']):
        return jsonify(dashboard.api_cache['stats'])
    
    # Generate fresh data
    stats = dashboard.parse_log_files()
    system_info = {
        'cpu_usage': psutil.cpu_percent(interval=None),  # Non-blocking CPU usage
        'memory_usage': psutil.virtual_memory().percent,
        'timestamp': datetime.now().isoformat()
    }
    
    response_data = {**stats, **system_info}
    
    # Cache the response
    dashboard.api_cache['stats'] = response_data
    dashboard.api_cache['stats_timestamp'] = current_time
    
    return jsonify(response_data)

@app.route('/api/stats/history')
def api_stats_history():
    """API endpoint for statistics history"""
    hours = request.args.get('hours', 24, type=int)
    history = dashboard.get_stats_history(hours)
    
    return jsonify([{
        'timestamp': row[0],
        'total_packets': row[1],
        'blocked_packets': row[2],
        'allowed_packets': row[3],
        'ddos_attacks': row[4],
        'port_scans': row[5],
        'cpu_usage': row[6],
        'memory_usage': row[7]
    } for row in history])

@app.route('/logs')
def logs():
    """Logs viewing page"""
    log_type = request.args.get('type', 'blocked')
    limit = request.args.get('limit', 100, type=int)
    
    log_entries = dashboard.get_recent_logs(log_type, limit)
    
    return render_template('logs.html', 
                         log_entries=log_entries, 
                         log_type=log_type,
                         limit=limit)

@app.route('/config')
def config():
    """Configuration management page"""
    config = dashboard.load_config()
    return render_template('config.html', config=config)

@app.route('/config/save', methods=['POST'])
def save_config():
    """Save configuration changes"""
    try:
        config_data = request.get_json()
        dashboard.save_config(config_data)
        return jsonify({'success': True, 'message': 'Configuration saved successfully'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/control')
def control():
    """Firewall control page"""
    return render_template('control.html')

@app.route('/api/firewall/status')
def firewall_status():
    """Get firewall process status"""
    try:
        # Check if firewall process is running
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if 'advanced_firewall.py' in ' '.join(proc.info['cmdline'] or []):
                return jsonify({'running': True, 'pid': proc.info['pid']})
        return jsonify({'running': False})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/firewall/start', methods=['POST'])
def start_firewall():
    """Start the firewall"""
    try:
        # Use virtual environment Python if available, otherwise system Python
        python_paths = [
            os.path.join('venv', 'Scripts', 'python.exe'),  # Windows venv
            os.path.join('venv', 'bin', 'python'),          # Linux/Mac venv
            'python'                                         # System Python
        ]
        
        python_exe = None
        for path in python_paths:
            if os.path.exists(path):
                python_exe = path
                break
        
        if not python_exe:
            python_exe = 'python'
        
        # Start firewall process
        process = subprocess.Popen([python_exe, 'advanced_firewall.py'], 
                                 stdout=subprocess.PIPE, 
                                 stderr=subprocess.PIPE,
                                 creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0)
        
        # Give it a moment to start and check if it's still running
        import time
        time.sleep(2)
        
        if process.poll() is None:
            return jsonify({'success': True, 'message': 'Firewall started successfully'})
        else:
            # Process died, get error output
            stdout, stderr = process.communicate()
            error_msg = stderr.decode() if stderr else stdout.decode()
            return jsonify({'success': False, 'message': f'Firewall failed to start: {error_msg}'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/stop', methods=['POST'])
def stop_firewall():
    """Stop the firewall"""
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if 'advanced_firewall.py' in ' '.join(proc.info['cmdline'] or []):
                proc.terminate()
                return jsonify({'success': True, 'message': 'Firewall stopped'})
        return jsonify({'success': False, 'message': 'Firewall not running'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/reload-config', methods=['POST'])
def reload_config():
    """Reload firewall configuration"""
    try:
        # On Windows, we'll restart the firewall since SIGUSR1 is not available
        # First check if firewall is running
        firewall_proc = None
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if 'advanced_firewall.py' in ' '.join(proc.info['cmdline'] or []):
                firewall_proc = proc
                break
        
        if not firewall_proc:
            return jsonify({'success': False, 'message': 'Firewall not running'})
        
        # On Windows, create a signal file to trigger reload
        if os.name == 'nt':
            # Create a reload signal file
            with open('reload_signal.txt', 'w') as f:
                f.write('reload')
            return jsonify({'success': True, 'message': 'Configuration reload requested'})
        else:
            # On Unix systems, use SIGUSR1
            firewall_proc.send_signal(signal.SIGUSR1)
            return jsonify({'success': True, 'message': 'Configuration reloaded'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/clear-temp-blocks', methods=['POST'])
def clear_temp_blocks():
    """Clear temporary IP blocks"""
    try:
        # Check if firewall is running
        firewall_proc = None
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if 'advanced_firewall.py' in ' '.join(proc.info['cmdline'] or []):
                firewall_proc = proc
                break
        
        if not firewall_proc:
            return jsonify({'success': False, 'message': 'Firewall not running'})
        
        # On Windows, create a signal file to trigger clear temp blocks
        if os.name == 'nt':
            # Create a clear blocks signal file
            with open('clear_blocks_signal.txt', 'w') as f:
                f.write('clear_blocks')
            return jsonify({'success': True, 'message': 'Temporary blocks clear requested'})
        else:
            # On Unix systems, use SIGUSR2
            firewall_proc.send_signal(signal.SIGUSR2)
            return jsonify({'success': True, 'message': 'Temporary blocks cleared'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/block-ip', methods=['POST'])
def block_ip():
    """Add IP to blocked list"""
    try:
        data = request.get_json()
        ip_address = data.get('ip')
        reason = data.get('reason', 'Manual block')
        
        if not ip_address:
            return jsonify({'success': False, 'message': 'IP address required'})
        
        # Validate IP address
        try:
            import ipaddress
            ipaddress.ip_address(ip_address)
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid IP address'})
        
        # Load current config
        config = dashboard.load_config()
        
        # Add IP to blocked list if not already present
        if ip_address not in config.get('blocked_ips', []):
            config.setdefault('blocked_ips', []).append(ip_address)
            dashboard.save_config(config)
            
            # Log the block
            conn = sqlite3.connect(dashboard.db_file)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (ip_address, reason)
                VALUES (?, ?)
            ''', (ip_address, reason))
            conn.commit()
            conn.close()
            
            return jsonify({'success': True, 'message': f'IP {ip_address} blocked successfully'})
        else:
            return jsonify({'success': False, 'message': 'IP already blocked'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/unblock-ip', methods=['POST'])
def unblock_ip():
    """Remove IP from blocked list"""
    try:
        data = request.get_json()
        ip_address = data.get('ip')
        
        if not ip_address:
            return jsonify({'success': False, 'message': 'IP address required'})
        
        # Load current config
        config = dashboard.load_config()
        
        # Remove IP from blocked list
        if ip_address in config.get('blocked_ips', []):
            config['blocked_ips'].remove(ip_address)
            dashboard.save_config(config)
            
            # Remove from database
            conn = sqlite3.connect(dashboard.db_file)
            cursor = conn.cursor()
            cursor.execute('DELETE FROM blocked_ips WHERE ip_address = ?', (ip_address,))
            conn.commit()
            conn.close()
            
            return jsonify({'success': True, 'message': f'IP {ip_address} unblocked successfully'})
        else:
            return jsonify({'success': False, 'message': 'IP not in blocked list'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/block-port', methods=['POST'])
def block_port():
    """Add port to blocked list"""
    try:
        data = request.get_json()
        port = data.get('port')
        
        if not port:
            return jsonify({'success': False, 'message': 'Port number required'})
        
        try:
            port = int(port)
            if port < 1 or port > 65535:
                raise ValueError()
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid port number (1-65535)'})
        
        # Load current config
        config = dashboard.load_config()
        
        # Add port to blocked list if not already present
        if port not in config.get('blocked_ports', []):
            config.setdefault('blocked_ports', []).append(port)
            dashboard.save_config(config)
            return jsonify({'success': True, 'message': f'Port {port} blocked successfully'})
        else:
            return jsonify({'success': False, 'message': 'Port already blocked'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/unblock-port', methods=['POST'])
def unblock_port():
    """Remove port from blocked list"""
    try:
        data = request.get_json()
        port = data.get('port')
        
        if not port:
            return jsonify({'success': False, 'message': 'Port number required'})
        
        try:
            port = int(port)
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid port number'})
        
        # Load current config
        config = dashboard.load_config()
        
        # Remove port from blocked list
        if port in config.get('blocked_ports', []):
            config['blocked_ports'].remove(port)
            dashboard.save_config(config)
            return jsonify({'success': True, 'message': f'Port {port} unblocked successfully'})
        else:
            return jsonify({'success': False, 'message': 'Port not in blocked list'})
            
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/blocked-ips')
def get_blocked_ips():
    """Get list of blocked IPs"""
    try:
        conn = sqlite3.connect(dashboard.db_file)
        cursor = conn.cursor()
        cursor.execute('''
            SELECT ip_address, reason, timestamp, unblock_time
            FROM blocked_ips
            ORDER BY timestamp DESC
        ''')
        results = cursor.fetchall()
        conn.close()
        
        blocked_ips = [{
            'ip': row[0],
            'reason': row[1],
            'timestamp': row[2],
            'unblock_time': row[3]
        } for row in results]
        
        return jsonify({'blocked_ips': blocked_ips})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/firewall/update-settings', methods=['POST'])
def update_firewall_settings():
    """Update firewall settings"""
    try:
        data = request.get_json()
        
        # Load current config
        config = dashboard.load_config()
        
        # Update settings
        if 'ddos_threshold' in data:
            config.setdefault('ddos_settings', {})['threshold'] = int(data['ddos_threshold'])
        if 'ddos_time_window' in data:
            config.setdefault('ddos_settings', {})['time_window'] = int(data['ddos_time_window'])
        if 'ddos_block_duration' in data:
            config.setdefault('ddos_settings', {})['block_duration'] = int(data['ddos_block_duration'])
        
        if 'port_scan_threshold' in data:
            config.setdefault('port_scan_settings', {})['threshold'] = int(data['port_scan_threshold'])
        if 'port_scan_time_window' in data:
            config.setdefault('port_scan_settings', {})['time_window'] = int(data['port_scan_time_window'])
        if 'port_scan_block_duration' in data:
            config.setdefault('port_scan_settings', {})['block_duration'] = int(data['port_scan_block_duration'])
        
        if 'enable_ddos_protection' in data:
            config.setdefault('firewall_settings', {})['enable_ddos_protection'] = bool(data['enable_ddos_protection'])
        if 'enable_port_scan_detection' in data:
            config.setdefault('firewall_settings', {})['enable_port_scan_detection'] = bool(data['enable_port_scan_detection'])
        if 'enable_geoip' in data:
            config.setdefault('firewall_settings', {})['enable_geoip'] = bool(data['enable_geoip'])
        
        # Save config
        dashboard.save_config(config)
        
        return jsonify({'success': True, 'message': 'Settings updated successfully'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/firewall/settings')
def get_firewall_settings():
    """Get current firewall settings"""
    try:
        config = dashboard.load_config()
        
        settings = {
            'firewall_settings': config.get('firewall_settings', {}),
            'ddos_settings': config.get('ddos_settings', {}),
            'port_scan_settings': config.get('port_scan_settings', {}),
            'blocked_ips': config.get('blocked_ips', []),
            'blocked_ports': config.get('blocked_ports', []),
            'blocked_countries': config.get('blocked_countries', []),
            'allowed_ips': config.get('allowed_ips', [])
        }
        
        return jsonify(settings)
        
    except Exception as e:
        return jsonify({'error': str(e)})

if __name__ == '__main__':
    # Create templates directory if it doesn't exist
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static', exist_ok=True)
    
    print("Starting Firewall Web Dashboard...")
    print("Access the dashboard at: http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)
