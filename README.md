# Advanced Real-time Packet-Filtering Firewall

A comprehensive cybersecurity firewall solution designed for real-time network traffic monitoring and threat detection. This advanced firewall system provides multi-layered security with intelligent threat detection, automated blocking, and comprehensive logging capabilities.

## 🔥 Features

### Core Security Features
- **Real-time Packet Filtering** - Monitor and filter network traffic based on IP, port, and protocol rules
- **Multi-threaded Architecture** - High-performance traffic handling with configurable worker threads
- **Stateful Connection Tracking** - Track TCP connection states to prevent session hijacking
- **DDoS Attack Detection** - Automatic detection and mitigation of distributed denial-of-service attacks
- **Port Scanning Detection** - Identify and block port scanning attempts
- **GeoIP-based Blocking** - Block traffic from specific countries using MaxMind GeoIP database
- **Custom Security Policies** - Flexible rule configuration for different network environments

### Advanced Features
- **Web-based Dashboard** - Real-time monitoring and management interface
- **Comprehensive Logging** - Detailed audit trails for security analysis
- **Log Analysis Tools** - Advanced analytics for threat detection and reporting
- **Performance Testing Suite** - Comprehensive testing framework for validation
- **Configuration Management** - JSON-based configuration with hot-reload capability
- **Temporary IP Blocking** - Time-based automatic unblocking for dynamic threats

### Monitoring & Management
- **Real-time Statistics** - Live traffic metrics and security event monitoring
- **Threat Analysis** - Automated threat detection with severity scoring
- **Visual Reports** - Charts and graphs for traffic pattern analysis
- **Alert System** - Configurable alerts for security events
- **Remote Management** - Web-based control panel for firewall operations

## 📋 Requirements

### System Requirements
- **Operating System**: Linux (Ubuntu 18.04+, CentOS 7+, Debian 9+)
- **Python**: 3.7 or higher
- **Memory**: Minimum 2GB RAM (4GB+ recommended for high traffic)
- **Storage**: 10GB free space for logs and databases
- **Network**: Administrative privileges for packet capture

### Python Dependencies
```bash
pip install scapy flask psutil geoip2 matplotlib pandas sqlite3 requests
```

### Optional Dependencies
- **MaxMind GeoLite2 Database** - For GeoIP blocking functionality
- **systemd** - For service management on Linux systems

## 🚀 Quick Start

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/your-repo/advanced-firewall.git
cd advanced-firewall

# Install dependencies
pip install -r requirements.txt

# Make scripts executable
chmod +x advanced_firewall.py
chmod +x enhanced_tester.py
chmod +x log_analyzer.py
```

### 2. Configuration

Edit `firewall_config.json` to customize your firewall settings:

```json
{
    "firewall_settings": {
        "interface": "all",
        "log_level": "INFO",
        "max_threads": 10,
        "enable_geoip": true,
        "enable_ddos_protection": true,
        "enable_port_scan_detection": true
    },
    "blocked_ips": ["192.168.1.105"],
    "blocked_ports": [9999, 1337, 31337],
    "blocked_countries": ["RU", "CN", "KP"],
    "ddos_settings": {
        "threshold": 100,
        "time_window": 10,
        "block_duration": 300
    }
}
```

### 3. Start the Firewall

```bash
# Start the main firewall (requires root privileges)
sudo python3 advanced_firewall.py

# Or start the web dashboard
python3 web_dashboard.py
```

### 4. Access Web Dashboard

Open your browser and navigate to `http://localhost:5000` to access the web-based management interface.

## 📖 Detailed Usage

### Command Line Interface

#### Starting the Firewall
```bash
# Basic startup
sudo python3 advanced_firewall.py

# With custom configuration
sudo python3 advanced_firewall.py --config custom_config.json

# Debug mode
sudo python3 advanced_firewall.py --debug
```

#### Log Analysis
```bash
# Analyze logs from the last 24 hours
python3 log_analyzer.py --analyze 24

# Import and analyze specific log files
python3 log_analyzer.py --import-logs blocked_packets.log allowed_packets.log

# Generate comprehensive report
python3 log_analyzer.py --report security_report.txt --visualize

# Show only threats
python3 log_analyzer.py --threats-only --analyze 12
```

#### Testing Suite
```bash
# Run all tests
python3 enhanced_tester.py --target 192.168.1.100

# Run specific test categories
python3 enhanced_tester.py --test security
python3 enhanced_tester.py --test performance --duration 60 --pps 200

# Test with custom configuration
python3 enhanced_tester.py --config test_config.json
```

### Web Dashboard Features

#### Dashboard Overview
- **Real-time Statistics** - Live packet counts, block rates, and system metrics
- **Traffic Visualization** - Charts showing traffic patterns and protocol distribution
- **System Information** - CPU, memory, and disk usage monitoring
- **Firewall Status** - Current operational status and configuration

#### Log Management
- **Live Log Viewing** - Real-time log streaming with filtering capabilities
- **Log Search** - Advanced search and filtering options
- **Export Functions** - Export logs in TXT, CSV, or JSON formats
- **Log Rotation** - Automatic log management and archival

#### Configuration Management
- **Rule Editor** - Web-based interface for firewall rule management
- **Security Settings** - Configure DDoS protection and port scan detection
- **GeoIP Management** - Country-based blocking configuration
- **Backup/Restore** - Configuration backup and restoration tools

#### Control Panel
- **Start/Stop/Restart** - Firewall service management
- **Real-time Console** - Live firewall output monitoring
- **Performance Metrics** - System performance and throughput statistics
- **Emergency Controls** - Quick response tools for security incidents

## 🔧 Configuration Reference

### Firewall Settings

| Setting | Description | Default | Options |
|---------|-------------|---------|---------|
| `interface` | Network interface to monitor | `"all"` | Interface name or "all" |
| `log_level` | Logging verbosity | `"INFO"` | DEBUG, INFO, WARNING, ERROR |
| `max_threads` | Worker thread count | `10` | 1-50 |
| `enable_geoip` | GeoIP blocking | `true` | true/false |
| `enable_ddos_protection` | DDoS detection | `true` | true/false |
| `enable_port_scan_detection` | Port scan detection | `true` | true/false |

### Security Rules

#### IP Blocking
```json
"blocked_ips": [
    "192.168.1.105",
    "10.0.0.100",
    "203.0.113.0/24"
]
```

#### Port Blocking
```json
"blocked_ports": [
    9999,    // Backdoor port
    1337,    // Elite hacker port
    31337,   // BackOrifice
    12345,   // NetBus
    54321    // Back Orifice 2000
]
```

#### Country Blocking
```json
"blocked_countries": [
    "RU",    // Russia
    "CN",    // China
    "KP",    // North Korea
    "IR"     // Iran
]
```

### DDoS Protection Settings

| Parameter | Description | Default | Range |
|-----------|-------------|---------|-------|
| `threshold` | Packets per time window | `100` | 10-1000 |
| `time_window` | Detection window (seconds) | `10` | 1-60 |
| `block_duration` | Block time (seconds) | `300` | 60-3600 |

### Port Scan Detection

| Parameter | Description | Default | Range |
|-----------|-------------|---------|-------|
| `threshold` | Unique ports threshold | `10` | 5-100 |
| `time_window` | Detection window (seconds) | `5` | 1-30 |
| `block_duration` | Block time (seconds) | `600` | 60-3600 |

## 📊 Monitoring and Analysis

### Log Files

The firewall generates several log files for different types of events:

- **`blocked_packets.log`** - All blocked traffic with reasons
- **`allowed_packets.log`** - Permitted traffic for analysis
- **`security_events.log`** - Security alerts and threat detection
- **`firewall_stats.db`** - SQLite database with historical statistics

### Log Format

```
2024-01-15 14:30:25 - [BLOCKED] [DDOS] DDoS Attack: 192.168.1.100 -> 8.8.8.8
2024-01-15 14:30:26 - [BLOCKED] [PORT_SCAN] Port Scan: 10.0.0.50 -> 192.168.1.1
2024-01-15 14:30:27 - [ALLOWED] [TCP] Allowed: 192.168.1.10 -> 93.184.216.34
```

### Analysis Reports

The log analyzer generates comprehensive reports including:

- **Traffic Statistics** - Packet counts, protocols, and patterns
- **Threat Analysis** - Security events with severity scoring
- **Performance Metrics** - System performance and throughput
- **Recommendations** - Security improvement suggestions

### Visualization

Generate visual reports with:
```bash
python3 log_analyzer.py --visualize --analyze 24
```

This creates charts showing:
- Traffic distribution (blocked vs allowed)
- Protocol usage patterns
- Hourly traffic trends
- Top source IPs and ports

## 🧪 Testing

### Automated Testing Suite

The enhanced testing suite validates all firewall functionality:

```bash
# Complete test suite
python3 enhanced_tester.py --test all

# Security-specific tests
python3 enhanced_tester.py --test security

# Performance testing
python3 enhanced_tester.py --test performance --duration 120 --pps 500
```

### Test Categories

1. **Basic Connectivity Tests**
   - ICMP ping responses
   - Protocol handling (TCP, UDP, ICMP)
   - Network interface validation

2. **Security Feature Tests**
   - Port filtering validation
   - IP blocking verification
   - Stateful connection tracking
   - DDoS protection triggers
   - Port scan detection

3. **Performance Tests**
   - High-volume traffic handling
   - Multi-threaded processing
   - Memory and CPU usage
   - Log generation performance

### Manual Testing

#### Test DDoS Protection
```bash
# Generate high-frequency traffic
for i in {1..150}; do
    nmap -sS -p 80 target_ip &
done
```

#### Test Port Scanning Detection
```bash
# Rapid port scan
nmap -sS -p 1-1000 target_ip
```

#### Test GeoIP Blocking
```bash
# Use VPN or proxy from blocked country
curl -x proxy_from_blocked_country http://target_ip
```

## 🔒 Security Considerations

### Deployment Security

1. **Run with Minimal Privileges**
   - Use dedicated firewall user account
   - Limit file system access
   - Enable SELinux/AppArmor if available

2. **Network Security**
   - Deploy on dedicated firewall host
   - Secure management interfaces
   - Use encrypted connections for remote access

3. **Log Security**
   - Protect log files from tampering
   - Implement log rotation and archival
   - Monitor for log manipulation attempts

### Performance Optimization

1. **Hardware Recommendations**
   - Multi-core CPU for threading
   - Sufficient RAM for packet buffering
   - Fast storage for log writing
   - Multiple network interfaces for segmentation

2. **Configuration Tuning**
   - Adjust thread count based on CPU cores
   - Optimize detection thresholds for environment
   - Configure appropriate log retention policies
   - Use efficient rule ordering

## 🐛 Troubleshooting

### Common Issues

#### Permission Errors
```bash
# Ensure proper privileges for packet capture
sudo setcap cap_net_raw+ep /usr/bin/python3
# Or run with sudo
sudo python3 advanced_firewall.py
```

#### High CPU Usage
- Reduce thread count in configuration
- Increase detection thresholds
- Optimize rule sets
- Check for log file I/O bottlenecks

#### Memory Issues
- Monitor packet queue size
- Implement connection cleanup
- Adjust log rotation settings
- Check for memory leaks in long-running processes

#### Network Interface Issues
```bash
# List available interfaces
ip link show

# Check interface permissions
sudo tcpdump -i interface_name

# Verify firewall can access interface
sudo python3 -c "from scapy.all import *; print(get_if_list())"
```

### Debug Mode

Enable debug logging for troubleshooting:
```json
{
    "firewall_settings": {
        "log_level": "DEBUG"
    }
}
```

### Log Analysis for Issues

```bash
# Check for errors in logs
grep -i error *.log

# Monitor real-time issues
tail -f blocked_packets.log | grep ERROR

# Analyze performance issues
python3 log_analyzer.py --analyze 1 --report debug_report.txt
```

## 🤝 Contributing

We welcome contributions to improve the firewall system:

1. **Fork the Repository**
2. **Create Feature Branch** (`git checkout -b feature/new-feature`)
3. **Commit Changes** (`git commit -am 'Add new feature'`)
4. **Push to Branch** (`git push origin feature/new-feature`)
5. **Create Pull Request**

### Development Guidelines

- Follow PEP 8 style guidelines
- Add comprehensive tests for new features
- Update documentation for changes
- Ensure backward compatibility
- Test on multiple platforms

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **Scapy** - Packet manipulation library
- **Flask** - Web framework for dashboard
- **MaxMind** - GeoIP database provider
- **Security Community** - Threat intelligence and best practices

## 📞 Support

For support and questions:

- **Documentation**: Check this README and inline code comments
- **Issues**: Report bugs and feature requests via GitHub Issues
- **Security**: Report security vulnerabilities privately
- **Community**: Join discussions in project forums

---

**⚠️ Important Security Notice**: This firewall is designed for educational and legitimate security purposes. Always ensure compliance with local laws and regulations when deploying network security tools. The developers are not responsible for misuse of this software.

**🔧 System Requirements**: This firewall requires administrative privileges and may need specific network configurations. Test thoroughly in a controlled environment before production deployment.
