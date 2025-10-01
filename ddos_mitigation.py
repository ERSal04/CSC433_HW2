#!/usr/bin/env python3
"""
DDoS Mitigation Script for Homework Problems 1-3
Implements protection against SYN Flood, Slowloris, and DNS Amplification attacks
Run with: sudo python3 ddos_mitigation.py
"""

import subprocess
import sys
import argparse
import time

def run_command(command, description=""):
    """Execute a shell command and handle errors."""
    if description:
        print(f"\n[*] {description}")
    
    try:
        if isinstance(command, str):
            result = subprocess.run(command, shell=True, check=True, 
                                  text=True, capture_output=True)
        else:
            result = subprocess.run(command, check=True, 
                                  text=True, capture_output=True)
        
        if result.stdout:
            print(f"    {result.stdout.strip()}")
        return True
    except subprocess.CalledProcessError as e:
        print(f"    [ERROR] Command failed: {e}")
        if e.stderr:
            print(f"    [STDERR] {e.stderr}")
        return False

def check_root():
    """Verify script is running with root privileges."""
    if subprocess.run(['id', '-u'], capture_output=True, text=True).stdout.strip() != '0':
        print("[ERROR] This script must be run with root privileges (sudo)")
        sys.exit(1)

def backup_iptables():
    """Backup current iptables rules."""
    print("\n" + "="*60)
    print("BACKING UP CURRENT IPTABLES RULES")
    print("="*60)
    
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    backup_file = f"/root/iptables_backup_{timestamp}.rules"
    
    run_command(f"iptables-save > {backup_file}", 
                f"Saving current rules to {backup_file}")
    print(f"[✓] Backup saved to: {backup_file}")

def mitigate_syn_flood(web_server_ip="127.0.0.1", port=80):
    """
    Homework Problem 1: SYN Flood Mitigation
    Implements rate limiting and connection tracking to prevent SYN flood attacks.
    """
    print("\n" + "="*60)
    print("PROBLEM 1: SYN FLOOD MITIGATION")
    print("="*60)
    
    # Allow established and related connections
    run_command(
        "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "Allowing established and related connections"
    )
    
    # Drop invalid packets
    run_command(
        "iptables -t mangle -A PREROUTING -m conntrack --ctstate INVALID -j DROP",
        "Dropping invalid packets"
    )
    
    # Drop new packets that aren't SYN
    run_command(
        "iptables -t mangle -A PREROUTING -p tcp ! --syn -m conntrack --ctstate NEW -j DROP",
        "Dropping non-SYN packets claiming to be new connections"
    )
    
    # Limit SYN packets per second per source IP
    run_command(
        "iptables -A INPUT -p tcp --syn -m limit --limit 10/s --limit-burst 20 -j ACCEPT",
        "Rate limiting SYN packets (10/sec with burst of 20)"
    )
    
    # Drop excessive SYN packets
    run_command(
        "iptables -A INPUT -p tcp --syn -j DROP",
        "Dropping excessive SYN packets beyond rate limit"
    )
    
    # Alternative: Use recent module for more granular control
    run_command(
        "iptables -I INPUT -p tcp --dport 80 -m state --state NEW -m recent --set",
        "Tracking new connections to port 80"
    )
    
    run_command(
        "iptables -I INPUT -p tcp --dport 80 -m state --state NEW -m recent --update --seconds 60 --hitcount 20 -j DROP",
        "Dropping IPs with >20 connections in 60 seconds"
    )
    
    print("\n[✓] SYN Flood mitigation rules applied")
    print("[!] Test with: sudo hping3 -S -p 80 --flood <target_ip>")

def mitigate_slowloris(web_server_ip="127.0.0.1", port=80):
    """
    Homework Problem 2: Slowloris (Application-Layer DDoS) Mitigation
    Implements connection limiting and timeout enforcement.
    """
    print("\n" + "="*60)
    print("PROBLEM 2: SLOWLORIS MITIGATION")
    print("="*60)
    
    # Limit concurrent connections per IP
    run_command(
        f"iptables -A INPUT -p tcp --dport {port} -m connlimit --connlimit-above 15 -j REJECT --reject-with tcp-reset",
        f"Limiting connections to port {port} (max 15 per IP)"
    )
    
    # Limit new connections per time period
    run_command(
        f"iptables -A INPUT -p tcp --dport {port} -m state --state NEW -m recent --name slowloris --set",
        "Tracking slow connection attempts"
    )
    
    run_command(
        f"iptables -A INPUT -p tcp --dport {port} -m state --state NEW -m recent --name slowloris --update --seconds 30 --hitcount 10 -j DROP",
        "Dropping IPs with >10 new connections in 30 seconds"
    )
    
    # Rate limit HTTP requests
    run_command(
        f"iptables -A INPUT -p tcp --dport {port} -m hashlimit --hashlimit-name http_limit --hashlimit-above 100/min --hashlimit-burst 200 --hashlimit-mode srcip -j DROP",
        "Rate limiting HTTP requests (100/min per IP)"
    )
    
    print("\n[✓] Slowloris mitigation rules applied")
    print("\n[!] Additional mitigation on web server:")
    print("    1. Enable mod_reqtimeout on Apache:")
    print("       sudo a2enmod reqtimeout")
    print("    2. Add to /etc/apache2/apache2.conf:")
    print("       <IfModule mod_reqtimeout.c>")
    print("         RequestReadTimeout header=20-40,minrate=500")
    print("         RequestReadTimeout body=20,minrate=500")
    print("       </IfModule>")
    print("    3. Restart Apache: sudo systemctl restart apache2")

def mitigate_dns_amplification(dns_server_ip="127.0.0.1"):
    """
    Homework Problem 3: DNS Amplification Attack Mitigation
    Prevents DNS server from being used in amplification attacks.
    """
    print("\n" + "="*60)
    print("PROBLEM 3: DNS AMPLIFICATION MITIGATION")
    print("="*60)
    
    # Rate limit outgoing DNS responses
    run_command(
        "iptables -A OUTPUT -p udp --sport 53 -m limit --limit 50/s --limit-burst 100 -j ACCEPT",
        "Rate limiting outgoing DNS responses (50/sec)"
    )
    
    # Drop excessive DNS responses
    run_command(
        "iptables -A OUTPUT -p udp --sport 53 -j DROP",
        "Dropping excessive DNS responses"
    )
    
    # Block DNS responses to spoofed/external IPs (if internal network is 192.168.x.x)
    run_command(
        "iptables -A OUTPUT -p udp --sport 53 ! -d 192.168.0.0/16 ! -d 127.0.0.0/8 -j DROP",
        "Blocking DNS responses to non-local addresses"
    )
    
    # Prevent DNS responses larger than queries (amplification indicator)
    run_command(
        "iptables -A OUTPUT -p udp --sport 53 -m length --length 512:65535 -m limit --limit 10/s -j ACCEPT",
        "Rate limiting large DNS responses (possible amplification)"
    )
    
    run_command(
        "iptables -A OUTPUT -p udp --sport 53 -m length --length 512:65535 -j DROP",
        "Dropping excessive large DNS responses"
    )
    
    # Rate limit incoming DNS queries
    run_command(
        "iptables -A INPUT -p udp --dport 53 -m hashlimit --hashlimit-name dns_query --hashlimit-above 20/sec --hashlimit-burst 50 --hashlimit-mode srcip -j DROP",
        "Rate limiting incoming DNS queries (20/sec per IP)"
    )
    
    print("\n[✓] DNS Amplification mitigation rules applied")
    print("\n[!] Additional DNS server configuration:")
    print("    1. Disable open recursion in BIND (/etc/bind/named.conf.options):")
    print("       recursion yes;")
    print("       allow-recursion { 127.0.0.1; 192.168.0.0/16; };")
    print("    2. Implement Response Rate Limiting (RRL)")
    print("    3. Restart BIND: sudo systemctl restart bind9")

def display_rules():
    """Display current iptables rules."""
    print("\n" + "="*60)
    print("CURRENT IPTABLES RULES")
    print("="*60)
    
    print("\n--- FILTER TABLE ---")
    run_command("iptables -L -n -v --line-numbers")
    
    print("\n--- MANGLE TABLE ---")
    run_command("iptables -t mangle -L -n -v --line-numbers")

def save_rules():
    """Make iptables rules persistent."""
    print("\n" + "="*60)
    print("SAVING IPTABLES RULES")
    print("="*60)
    
    # Check if iptables-persistent is installed
    check = subprocess.run(['dpkg', '-l', 'iptables-persistent'], 
                          capture_output=True, text=True)
    
    if 'ii' not in check.stdout:
        print("[!] Installing iptables-persistent...")
        run_command("DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent",
                   "Installing iptables-persistent")
    
    run_command("netfilter-persistent save", "Saving rules to persist across reboots")
    print("[✓] Rules saved successfully")

def clear_rules():
    """Clear all iptables rules."""
    print("\n" + "="*60)
    print("CLEARING ALL IPTABLES RULES")
    print("="*60)
    
    run_command("iptables -F", "Flushing all chains")
    run_command("iptables -X", "Deleting all user-defined chains")
    run_command("iptables -t mangle -F", "Flushing mangle table")
    run_command("iptables -t mangle -X", "Deleting mangle chains")
    run_command("iptables -P INPUT ACCEPT", "Setting INPUT policy to ACCEPT")
    run_command("iptables -P FORWARD ACCEPT", "Setting FORWARD policy to ACCEPT")
    run_command("iptables -P OUTPUT ACCEPT", "Setting OUTPUT policy to ACCEPT")
    
    print("[✓] All rules cleared")

def main():
    parser = argparse.ArgumentParser(
        description='DDoS Mitigation Script for Homework Problems 1-3',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Apply all mitigations:
    sudo python3 ddos_mitigation.py --all
  
  Apply specific mitigation:
    sudo python3 ddos_mitigation.py --syn-flood
    sudo python3 ddos_mitigation.py --slowloris
    sudo python3 ddos_mitigation.py --dns-amp
  
  Clear all rules:
    sudo python3 ddos_mitigation.py --clear
  
  Display current rules:
    sudo python3 ddos_mitigation.py --display
        """
    )
    
    parser.add_argument('--all', action='store_true',
                       help='Apply all DDoS mitigation rules')
    parser.add_argument('--syn-flood', action='store_true',
                       help='Apply SYN flood mitigation (Problem 1)')
    parser.add_argument('--slowloris', action='store_true',
                       help='Apply Slowloris mitigation (Problem 2)')
    parser.add_argument('--dns-amp', action='store_true',
                       help='Apply DNS amplification mitigation (Problem 3)')
    parser.add_argument('--web-server-ip', default='127.0.0.1',
                       help='Web server IP address (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=80,
                       help='Web server port (default: 80)')
    parser.add_argument('--dns-server-ip', default='127.0.0.1',
                       help='DNS server IP address (default: 127.0.0.1)')
    parser.add_argument('--backup', action='store_true',
                       help='Backup current iptables rules before applying')
    parser.add_argument('--save', action='store_true',
                       help='Save rules to persist across reboots')
    parser.add_argument('--display', action='store_true',
                       help='Display current iptables rules')
    parser.add_argument('--clear', action='store_true',
                       help='Clear all iptables rules')
    
    args = parser.parse_args()
    
    # Check for root privileges
    check_root()
    
    # Handle display and clear options
    if args.display:
        display_rules()
        return
    
    if args.clear:
        clear_rules()
        return
    
    # Check if no mitigation options were specified
    if not (args.all or args.syn_flood or args.slowloris or args.dns_amp):
        parser.print_help()
        return
    
    print("="*60)
    print("DDoS MITIGATION SCRIPT")
    print("="*60)
    print(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Backup if requested
    if args.backup:
        backup_iptables()
    
    # Apply mitigations
    if args.all or args.syn_flood:
        mitigate_syn_flood(args.web_server_ip, args.port)
    
    if args.all or args.slowloris:
        mitigate_slowloris(args.web_server_ip, args.port)
    
    if args.all or args.dns_amp:
        mitigate_dns_amplification(args.dns_server_ip)
    
    # Display applied rules
    display_rules()
    
    # Save if requested
    if args.save:
        save_rules()
    
    print("\n" + "="*60)
    print("MITIGATION COMPLETE")
    print("="*60)
    print("\n[!] Testing Instructions:")
    print("    1. Capture 'before' traffic in Wireshark (sudo wireshark, select lo)")
    print("    2. Run attack from attacker VM")
    print("    3. Observe blocked traffic in Wireshark")
    print("    4. Verify legitimate traffic still works")

if __name__ == "__main__":
    main()
