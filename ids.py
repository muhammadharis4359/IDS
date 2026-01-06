from scapy.all import *
import statistics
import time
import logging

# Setup logging to log detected suspicious activities
logging.basicConfig(filename='ids_log.txt', level=logging.INFO, format='%(asctime)s - %(message)s')

# Parameters for anomaly detection
packet_sizes = []
threshold_size = 2000  # Threshold for large packets (in bytes)

# Function to process packets and analyze anomalies
def analyze_packet(packet):
    # Capture packet size
    packet_size = len(packet)
    
    # Log packets size for analysis
    packet_sizes.append(packet_size)
    
    # Simple anomaly detection based on packet size
    if packet_size > threshold_size:
        logging.warning(f"Large Packet Detected: {packet_size} bytes from {packet.src} to {packet.dst}")
        print(f"Large Packet Detected: {packet_size} bytes from {packet.src} to {packet.dst}")
    
    # Calculate mean and std dev for packet sizes to detect traffic anomalies
    if len(packet_sizes) > 10:  # After capturing 10 packets, analyze traffic
        mean_size = statistics.mean(packet_sizes)
        stddev_size = statistics.stdev(packet_sizes)
        
        # Anomaly detection: If the packet size deviates too much from the mean
        if abs(packet_size - mean_size) > 3 * stddev_size:
            logging.warning(f"Anomaly Detected: Unusual packet size {packet_size} bytes from {packet.src}")
            print(f"Anomaly Detected: Unusual packet size {packet_size} bytes from {packet.src}")

# Function to start sniffing network traffic
def start_sniffing(interface="Ethernet"):  # Replace with your interface name (e.g., "Ethernet", "Wi-Fi")
    print("Starting to sniff network traffic...")
    sniff(iface=interface, prn=analyze_packet, store=0, timeout=60)  # Sniff for 60 seconds

# Start sniffing
start_sniffing()
