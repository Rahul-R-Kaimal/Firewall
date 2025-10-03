# Installation Guide - Advanced Firewall

This guide provides detailed installation instructions for the Advanced Real-time Packet-Filtering Firewall system.

## System Requirements

### Minimum Requirements
- **OS**: Linux (Ubuntu 18.04+, CentOS 7+, Debian 9+, RHEL 7+)
- **Python**: 3.7 or higher
- **RAM**: 2GB minimum (4GB+ recommended)
- **Storage**: 10GB free space
- **Network**: Root/sudo privileges for packet capture

### Recommended Requirements
- **OS**: Ubuntu 20.04 LTS or newer
- **Python**: 3.9 or higher
- **RAM**: 8GB or more
- **Storage**: 50GB+ for extensive logging
- **CPU**: Multi-core processor (4+ cores recommended)
- **Network**: Dedicated network interfaces for monitoring

## Pre-Installation Steps

### 1. Update System Packages

#### Ubuntu/Debian
```bash
sudo apt update && sudo apt upgrade -y
```

#### CentOS/RHEL
```bash
sudo yum update -y
# or for newer versions
sudo dnf update -y
```

### 2. Install Python and Dependencies

#### Ubuntu/Debian
```bash
# Install Python 3 and pip
sudo apt install python3 python3-pip python3-venv python3-dev -y

# Install system dependencies
sudo apt install build-essential libpcap-dev tcpdump -y

# Install network tools (optional but recommended)
sudo apt install nmap netcat-openbsd wireshark-common -y
```

#### CentOS/RHEL
```bash
# Install Python 3 and pip
sudo yum install python3 python3-pip python3-devel -y

# Install system dependencies
sudo yum groupinstall "Development Tools" -y
sudo yum install libpcap-devel tcpdump -y

# For newer versions (CentOS 8+/RHEL 8+)
sudo dnf install python3 python3-pip python3-devel -y
sudo dnf groupinstall "Development Tools" -y
sudo dnf install libpcap-devel tcpdump -y
```

### 3. Configure Network Permissions

```bash
# Allow Python to capture packets without sudo (optional)
sudo setcap cap_net_raw+ep $(which python3)

# Or create a dedicated user for the firewall
sudo useradd -r -s /bin/false firewall-user
sudo usermod -a -G firewall-user $USER
```

## Installation Methods

### Method 1: Git Clone (Recommended)

```bash
# Clone the repository
git clone https://github.com/your-repo/advanced-firewall.git
cd advanced-firewall

# Create virtual environment
python3 -m venv firewall-env
source firewall-env/bin/activate

# Install Python dependencies
pip install --upgrade pip
pip install -r requirements.txt

# Make scripts executable
chmod +x *.py
```

### Method 2: Download ZIP

```bash
# Download and extract
wget https://github.com/your-repo/advanced-firewall/archive/main.zip
unzip main.zip
cd advanced-firewall-main

# Create virtual environment
python3 -m venv firewall-env
source firewall-env/bin/activate

# Install dependencies
pip install -r requirements.txt
chmod +x *.py
```

### Method 3: Package Installation (if available)

```bash
# If packaged for your distribution
sudo apt install advanced-firewall  # Ubuntu/Debian
sudo yum install advanced-firewall  # CentOS/RHEL
```

## GeoIP Database Setup (Optional)

For GeoIP blocking functionality, download the MaxMind GeoLite2 database:

### 1. Register for MaxMind Account
- Visit https://www.maxmind.com/en/geolite2/signup
- Create a free account
- Generate a license key

### 2. Download GeoLite2 Database

```bash
# Create GeoIP directory
sudo mkdir -p /usr/share/GeoIP

# Download GeoLite2-Country database
cd /tmp
wget "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=YOUR_LICENSE_KEY&suffix=tar.gz" -O GeoLite2-Country.tar.gz

# Extract database
tar -xzf GeoLite2-Country.tar.gz
sudo cp GeoLite2-Country_*/GeoLite2-Country.mmdb /usr/share/GeoIP/

# Set permissions
sudo chmod 644 /usr/share/GeoIP/GeoLite2-Country.mmdb
```

### 3. Alternative: Use Package Manager

#### Ubuntu/Debian
```bash
sudo apt install geoip-database-extra
```

#### CentOS/RHEL
```bash
sudo yum install GeoIP-GeoLite-data
```

## Configuration

### 1. Initial Configuration

```bash
# Copy example configuration
cp firewall_config.json.example firewall_config.json

# Edit configuration
nano firewall_config.json
```

### 2. Basic Configuration Example

```json
{
    "firewall_settings": {
        "interface": "all",
        "log_level": "INFO",
        "max_threads": 4,
        "enable_geoip": false,
        "enable_ddos_protection": true,
        "enable_port_scan_detection": true
    },
    "blocked_ips": [],
    "blocked_ports": [9999, 1337],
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
```

## Service Installation (Optional)

### 1. Create Systemd Service

```bash
# Create service file
sudo nano /etc/systemd/system/advanced-firewall.service
```

Add the following content:

```ini
[Unit]
Description=Advanced Firewall Service
After=network.target
Wants=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/path/to/advanced-firewall
ExecStart=/path/to/advanced-firewall/firewall-env/bin/python /path/to/advanced-firewall/advanced_firewall.py
Restart=always
RestartSec=10
StandardOutput=syslog
StandardError=syslog
SyslogIdentifier=advanced-firewall

[Install]
WantedBy=multi-user.target
```

### 2. Enable and Start Service

```bash
# Reload systemd
sudo systemctl daemon-reload

# Enable service
sudo systemctl enable advanced-firewall

# Start service
sudo systemctl start advanced-firewall

# Check status
sudo systemctl status advanced-firewall
```

### 3. Web Dashboard Service

```bash
# Create dashboard service file
sudo nano /etc/systemd/system/firewall-dashboard.service
```

```ini
[Unit]
Description=Firewall Web Dashboard
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/path/to/advanced-firewall
ExecStart=/path/to/advanced-firewall/firewall-env/bin/python /path/to/advanced-firewall/web_dashboard.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
# Enable and start dashboard
sudo systemctl enable firewall-dashboard
sudo systemctl start firewall-dashboard
```

## Verification

### 1. Test Installation

```bash
# Activate virtual environment
source firewall-env/bin/activate

# Test basic functionality
python3 -c "from scapy.all import *; print('Scapy working')"
python3 -c "import flask; print('Flask working')"

# Run basic tests
python3 enhanced_tester.py --test basic
```

### 2. Test Network Capture

```bash
# Test packet capture (requires root)
sudo python3 -c "
from scapy.all import sniff
print('Testing packet capture...')
packets = sniff(count=5, timeout=10)
print(f'Captured {len(packets)} packets')
"
```

### 3. Test Web Dashboard

```bash
# Start dashboard
python3 web_dashboard.py

# Test in browser: http://localhost:5000
```

## Firewall Rules Configuration

### 1. iptables Integration (Optional)

```bash
# Allow firewall management traffic
sudo iptables -A INPUT -p tcp --dport 5000 -j ACCEPT

# Allow SSH for remote management
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Save rules
sudo iptables-save > /etc/iptables/rules.v4
```

### 2. Network Interface Configuration

```bash
# List available interfaces
ip link show

# Configure monitoring interface
sudo ip link set dev eth1 promisc on  # Enable promiscuous mode
```

## Security Hardening

### 1. File Permissions

```bash
# Set proper permissions
chmod 600 firewall_config.json
chmod 755 *.py
chmod 644 *.log

# Create log directory with proper permissions
sudo mkdir -p /var/log/advanced-firewall
sudo chown firewall-user:firewall-user /var/log/advanced-firewall
sudo chmod 755 /var/log/advanced-firewall
```

### 2. SELinux Configuration (if enabled)

```bash
# Check SELinux status
sestatus

# Create SELinux policy (if needed)
sudo setsebool -P httpd_can_network_connect 1
```

### 3. Firewall Integration

```bash
# Configure UFW (Ubuntu)
sudo ufw allow 5000/tcp  # Dashboard
sudo ufw allow 22/tcp    # SSH
sudo ufw enable

# Configure firewalld (CentOS/RHEL)
sudo firewall-cmd --permanent --add-port=5000/tcp
sudo firewall-cmd --permanent --add-port=22/tcp
sudo firewall-cmd --reload
```

## Troubleshooting Installation

### Common Issues

#### 1. Permission Denied Errors
```bash
# Fix packet capture permissions
sudo setcap cap_net_raw+ep $(which python3)

# Or run with sudo
sudo python3 advanced_firewall.py
```

#### 2. Python Module Import Errors
```bash
# Ensure virtual environment is activated
source firewall-env/bin/activate

# Reinstall dependencies
pip install --force-reinstall -r requirements.txt
```

#### 3. Network Interface Issues
```bash
# Check available interfaces
sudo tcpdump -D

# Test interface access
sudo tcpdump -i any -c 5
```

#### 4. GeoIP Database Issues
```bash
# Check database location
ls -la /usr/share/GeoIP/
ls -la /var/lib/GeoIP/

# Test GeoIP functionality
python3 -c "
import geoip2.database
reader = geoip2.database.Reader('/usr/share/GeoIP/GeoLite2-Country.mmdb')
response = reader.country('8.8.8.8')
print(response.country.iso_code)
"
```

### Log Analysis

```bash
# Check system logs
sudo journalctl -u advanced-firewall -f

# Check application logs
tail -f *.log

# Debug mode
python3 advanced_firewall.py --debug
```

## Performance Tuning

### 1. System Optimization

```bash
# Increase file descriptor limits
echo "* soft nofile 65536" | sudo tee -a /etc/security/limits.conf
echo "* hard nofile 65536" | sudo tee -a /etc/security/limits.conf

# Optimize network buffers
echo "net.core.rmem_max = 134217728" | sudo tee -a /etc/sysctl.conf
echo "net.core.wmem_max = 134217728" | sudo tee -a /etc/sysctl.conf
sudo sysctl -p
```

### 2. Application Tuning

```json
{
    "firewall_settings": {
        "max_threads": 8,
        "log_level": "WARNING"
    }
}
```

## Uninstallation

### 1. Stop Services

```bash
# Stop services
sudo systemctl stop advanced-firewall
sudo systemctl stop firewall-dashboard

# Disable services
sudo systemctl disable advanced-firewall
sudo systemctl disable firewall-dashboard

# Remove service files
sudo rm /etc/systemd/system/advanced-firewall.service
sudo rm /etc/systemd/system/firewall-dashboard.service
sudo systemctl daemon-reload
```

### 2. Remove Files

```bash
# Remove application directory
rm -rf /path/to/advanced-firewall

# Remove logs (optional)
sudo rm -rf /var/log/advanced-firewall

# Remove GeoIP database (optional)
sudo rm -f /usr/share/GeoIP/GeoLite2-Country.mmdb
```

### 3. Clean System

```bash
# Remove Python packages (if not needed elsewhere)
pip uninstall -r requirements.txt -y

# Remove system packages (optional)
sudo apt remove python3-dev build-essential libpcap-dev
```

## Next Steps

After successful installation:

1. **Configure Rules** - Customize firewall rules for your environment
2. **Test Functionality** - Run the test suite to verify operation
3. **Monitor Logs** - Check log files for proper operation
4. **Access Dashboard** - Use the web interface for management
5. **Set Up Monitoring** - Configure alerts and notifications
6. **Regular Updates** - Keep the system updated with latest security patches

For detailed usage instructions, see the main [README.md](README.md) file.

