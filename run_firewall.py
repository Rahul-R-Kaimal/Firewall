#!/usr/bin/env python3
"""
Firewall Launcher Script
========================

Convenient launcher script for the Advanced Firewall system.
Provides easy startup options and environment checking.
"""

import os
import sys
import subprocess
import argparse
import json
import time
from pathlib import Path


def check_requirements():
    """Check if all requirements are met"""
    print("Checking system requirements...")
    
    # Check Python version
    if sys.version_info < (3, 7):
        print("❌ Python 3.7 or higher is required")
        return False
    print("✅ Python version OK")
    
    # Check if running as root (for packet capture)
    if os.geteuid() != 0:
        print("⚠️  Warning: Not running as root. Packet capture may fail.")
        print("   Consider running with sudo or setting capabilities:")
        print("   sudo setcap cap_net_raw+ep $(which python3)")
    else:
        print("✅ Running with root privileges")
    
    # Check required modules
    required_modules = [
        'scapy', 'flask', 'psutil', 'geoip2', 
        'matplotlib', 'pandas', 'requests'
    ]
    
    missing_modules = []
    for module in required_modules:
        try:
            __import__(module)
            print(f"✅ {module} module available")
        except ImportError:
            missing_modules.append(module)
            print(f"❌ {module} module missing")
    
    if missing_modules:
        print(f"\nMissing modules: {', '.join(missing_modules)}")
        print("Install with: pip install -r requirements.txt")
        return False
    
    # Check configuration file
    if not os.path.exists('firewall_config.json'):
        print("⚠️  Configuration file not found, will use defaults")
    else:
        print("✅ Configuration file found")
    
    return True


def create_default_config():
    """Create default configuration file"""
    default_config = {
        "firewall_settings": {
            "interface": "all",
            "log_level": "INFO",
            "max_threads": 10,
            "enable_geoip": False,
            "enable_ddos_protection": True,
            "enable_port_scan_detection": True
        },
        "blocked_ips": [],
        "blocked_ports": [9999, 1337, 31337],
        "blocked_countries": [],
        "allowed_ips": [
            "192.168.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12"
        ],
        "ddos_settings": {
            "threshold": 100,
            "time_window": 10,
            "block_duration": 300
        },
        "port_scan_settings": {
            "threshold": 10,
            "time_window": 5,
            "block_duration": 600
        },
        "logging": {
            "blocked_log": "blocked_packets.log",
            "allowed_log": "allowed_packets.log",
            "security_log": "security_events.log"
        }
    }
    
    with open('firewall_config.json', 'w') as f:
        json.dump(default_config, f, indent=4)
    
    print("✅ Created default configuration file: firewall_config.json")


def start_firewall(config_file=None, debug=False):
    """Start the main firewall"""
    print("\n🔥 Starting Advanced Firewall...")
    
    cmd = [sys.executable, 'advanced_firewall.py']
    
    if config_file:
        cmd.extend(['--config', config_file])
    
    if debug:
        cmd.append('--debug')
    
    try:
        subprocess.run(cmd, check=True)
    except KeyboardInterrupt:
        print("\n🛑 Firewall stopped by user")
    except subprocess.CalledProcessError as e:
        print(f"❌ Firewall failed to start: {e}")
        return False
    except FileNotFoundError:
        print("❌ advanced_firewall.py not found in current directory")
        return False
    
    return True


def start_dashboard():
    """Start the web dashboard"""
    print("\n🌐 Starting Web Dashboard...")
    
    try:
        subprocess.run([sys.executable, 'web_dashboard.py'], check=True)
    except KeyboardInterrupt:
        print("\n🛑 Dashboard stopped by user")
    except subprocess.CalledProcessError as e:
        print(f"❌ Dashboard failed to start: {e}")
        return False
    except FileNotFoundError:
        print("❌ web_dashboard.py not found in current directory")
        return False
    
    return True


def run_tests(test_type='all', target='127.0.0.1'):
    """Run firewall tests"""
    print(f"\n🧪 Running {test_type} tests...")
    
    cmd = [sys.executable, 'enhanced_tester.py', '--test', test_type, '--target', target]
    
    try:
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
        print(result.stdout)
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Tests failed: {e}")
        if e.stdout:
            print("STDOUT:", e.stdout)
        if e.stderr:
            print("STDERR:", e.stderr)
        return False
    except FileNotFoundError:
        print("❌ enhanced_tester.py not found in current directory")
        return False


def analyze_logs(hours=24, report_file=None):
    """Analyze firewall logs"""
    print(f"\n📊 Analyzing logs for the last {hours} hours...")
    
    cmd = [sys.executable, 'log_analyzer.py', '--analyze', str(hours)]
    
    if report_file:
        cmd.extend(['--report', report_file])
    
    cmd.append('--visualize')
    
    try:
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
        print(result.stdout)
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Log analysis failed: {e}")
        return False
    except FileNotFoundError:
        print("❌ log_analyzer.py not found in current directory")
        return False


def show_status():
    """Show firewall status"""
    print("\n📈 Firewall Status")
    print("=" * 40)
    
    # Check if firewall is running
    try:
        import psutil
        firewall_running = False
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if proc.info['cmdline'] and 'advanced_firewall.py' in ' '.join(proc.info['cmdline']):
                print(f"✅ Firewall running (PID: {proc.info['pid']})")
                firewall_running = True
                break
        
        if not firewall_running:
            print("❌ Firewall not running")
        
        # Check dashboard
        dashboard_running = False
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if proc.info['cmdline'] and 'web_dashboard.py' in ' '.join(proc.info['cmdline']):
                print(f"✅ Dashboard running (PID: {proc.info['pid']})")
                dashboard_running = True
                break
        
        if not dashboard_running:
            print("❌ Dashboard not running")
        
    except ImportError:
        print("⚠️  psutil not available, cannot check process status")
    
    # Check log files
    log_files = ['blocked_packets.log', 'allowed_packets.log', 'security_events.log']
    for log_file in log_files:
        if os.path.exists(log_file):
            size = os.path.getsize(log_file)
            print(f"📄 {log_file}: {size} bytes")
        else:
            print(f"❌ {log_file}: Not found")
    
    # Check configuration
    if os.path.exists('firewall_config.json'):
        try:
            with open('firewall_config.json', 'r') as f:
                config = json.load(f)
            print(f"⚙️  Configuration: {len(config.get('blocked_ips', []))} blocked IPs, "
                  f"{len(config.get('blocked_ports', []))} blocked ports")
        except Exception as e:
            print(f"⚠️  Configuration error: {e}")
    else:
        print("❌ Configuration file not found")


def main():
    parser = argparse.ArgumentParser(
        description='Advanced Firewall Launcher',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 run_firewall.py --start-firewall
  python3 run_firewall.py --start-dashboard
  python3 run_firewall.py --test security
  python3 run_firewall.py --analyze-logs --hours 12
  python3 run_firewall.py --status
        """
    )
    
    parser.add_argument('--check-requirements', action='store_true',
                       help='Check system requirements')
    parser.add_argument('--create-config', action='store_true',
                       help='Create default configuration file')
    parser.add_argument('--start-firewall', action='store_true',
                       help='Start the main firewall')
    parser.add_argument('--start-dashboard', action='store_true',
                       help='Start the web dashboard')
    parser.add_argument('--test', choices=['basic', 'security', 'performance', 'all'],
                       help='Run firewall tests')
    parser.add_argument('--target', default='127.0.0.1',
                       help='Target IP for tests (default: 127.0.0.1)')
    parser.add_argument('--analyze-logs', action='store_true',
                       help='Analyze firewall logs')
    parser.add_argument('--hours', type=int, default=24,
                       help='Hours of logs to analyze (default: 24)')
    parser.add_argument('--report', help='Save analysis report to file')
    parser.add_argument('--status', action='store_true',
                       help='Show firewall status')
    parser.add_argument('--config', help='Configuration file to use')
    parser.add_argument('--debug', action='store_true',
                       help='Enable debug mode')
    
    args = parser.parse_args()
    
    # If no arguments provided, show help
    if len(sys.argv) == 1:
        parser.print_help()
        return
    
    print("🔥 Advanced Firewall Launcher")
    print("=" * 40)
    
    # Check requirements if requested or if starting firewall
    if args.check_requirements or args.start_firewall or args.start_dashboard:
        if not check_requirements():
            print("\n❌ Requirements check failed. Please install missing dependencies.")
            return 1
    
    # Create default config if requested
    if args.create_config:
        create_default_config()
    
    # Start firewall
    if args.start_firewall:
        if not start_firewall(args.config, args.debug):
            return 1
    
    # Start dashboard
    if args.start_dashboard:
        if not start_dashboard():
            return 1
    
    # Run tests
    if args.test:
        if not run_tests(args.test, args.target):
            return 1
    
    # Analyze logs
    if args.analyze_logs:
        if not analyze_logs(args.hours, args.report):
            return 1
    
    # Show status
    if args.status:
        show_status()
    
    return 0


if __name__ == "__main__":
    sys.exit(main())

