"""
Threat Shield Pro - Network & Resource Monitoring
Lightweight monitoring using psutil for network activity and system resources
"""

import psutil
import time
import threading
from typing import Dict, List, Optional
from collections import defaultdict
from src.logger import setup_logger

logger = setup_logger(__name__)


class NetworkMonitor:
    """
    Monitors network activity and system resource usage
    Provides data for ML anomaly detection
    """
    
    def __init__(self, monitoring_interval: int = 5):
        """
        Initialize network monitor
        
        Args:
            monitoring_interval: Seconds between monitoring samples
        """
        self.monitoring_interval = monitoring_interval
        self.is_monitoring = False
        self.monitor_thread: Optional[threading.Thread] = None
        
        # Current metrics
        self.current_metrics = {
            'connections': 0,
            'avg_packet_size': 0,
            'protocols': {},
            'bytes_sent': 0,
            'bytes_recv': 0,
            'timestamp': time.time()
        }
        
        # Process reference for resource tracking
        self.process = psutil.Process()
        
        logger.info("NetworkMonitor initialized")
    
    def get_network_connections(self) -> List[psutil._common.sconn]:
        """
        Get all active network connections
        
        Returns:
            List of network connection objects
        """
        try:
            connections = psutil.net_connections(kind='inet')
            return connections
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            logger.warning("Access denied to network connections, using limited data")
            return []
    
    def get_network_stats(self) -> Dict:
        """
        Collect current network statistics
        
        Returns:
            Dictionary with network metrics
        """
        connections = self.get_network_connections()
        
        # Count connections by protocol
        protocol_count = defaultdict(int)
        for conn in connections:
            if conn.type == 1:  # SOCK_STREAM
                protocol_count['TCP'] += 1
            elif conn.type == 2:  # SOCK_DGRAM
                protocol_count['UDP'] += 1
            else:
                protocol_count['OTHER'] += 1
        
        # Get network I/O statistics
        net_io = psutil.net_io_counters()
        
        # Simulate average packet size (in production, would use packet capture)
        # Using a heuristic based on bytes sent/received and connection count
        total_connections = len(connections) or 1
        avg_packet_size = (net_io.bytes_sent + net_io.bytes_recv) / (total_connections * 100)
        avg_packet_size = min(avg_packet_size, 1500)  # Cap at typical MTU
        
        stats = {
            'connections': len(connections),
            'avg_packet_size': int(avg_packet_size),
            'protocols': dict(protocol_count),
            'bytes_sent': net_io.bytes_sent,
            'bytes_recv': net_io.bytes_recv,
            'timestamp': time.time()
        }
        
        return stats
    
    def get_app_resource_usage(self) -> Dict[str, float]:
        """
        Get resource usage of Threat Shield Pro application itself
        
        Returns:
            Dictionary with CPU and memory usage
        """
        try:
            cpu_percent = self.process.cpu_percent(interval=0.1)
            memory_info = self.process.memory_info()
            memory_mb = memory_info.rss / (1024 * 1024)  # Convert to MB
            
            return {
                'cpu_percent': round(cpu_percent, 2),
                'memory_mb': round(memory_mb, 2)
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            logger.error("Failed to get app resource usage")
            return {'cpu_percent': 0.0, 'memory_mb': 0.0}
    
    def _monitoring_loop(self):
        """Background monitoring loop"""
        logger.info("Starting network monitoring loop")
        
        while self.is_monitoring:
            try:
                self.current_metrics = self.get_network_stats()
                logger.debug(f"Network stats updated: {self.current_metrics['connections']} connections")
            except Exception as e:
                logger.error(f"Error in monitoring loop: {e}")
            
            time.sleep(self.monitoring_interval)
        
        logger.info("Network monitoring loop stopped")
    
    def start_monitoring(self):
        """Start background network monitoring"""
        if self.is_monitoring:
            logger.warning("Monitoring already active")
            return
        
        self.is_monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        logger.info("Background monitoring started")
    
    def stop_monitoring(self):
        """Stop background network monitoring"""
        if not self.is_monitoring:
            return
        
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=self.monitoring_interval + 1)
        logger.info("Background monitoring stopped")
    
    def get_current_metrics(self) -> Dict:
        """
        Get the most recent network metrics
        
        Returns:
            Dictionary with current network statistics
        """
        return self.current_metrics.copy()
    
    def get_scan_data(self) -> Dict:
        """
        Get formatted data for ML model scanning
        
        Returns:
            Dictionary formatted for anomaly detection
        """
        metrics = self.get_current_metrics()
        
        # Format for ML model
        scan_data = {
            'connections': metrics['connections'],
            'avg_packet_size': metrics['avg_packet_size'],
            'protocols': metrics['protocols'],
            'tcp_ratio': metrics['protocols'].get('TCP', 0) / max(metrics['connections'], 1),
            'udp_ratio': metrics['protocols'].get('UDP', 0) / max(metrics['connections'], 1),
        }
        
        return scan_data


# Singleton instance
_monitor_instance: Optional[NetworkMonitor] = None


def get_monitor() -> NetworkMonitor:
    """
    Get or create the singleton NetworkMonitor instance
    
    Returns:
        NetworkMonitor instance
    """
    global _monitor_instance
    if _monitor_instance is None:
        _monitor_instance = NetworkMonitor()
    return _monitor_instance
