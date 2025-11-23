"""
Threat Shield Pro - Desktop Application
Lightweight Tkinter-based security dashboard
"""

import tkinter as tk
from tkinter import ttk, messagebox
import requests
import threading
import hashlib
from datetime import datetime
from typing import Optional

from src.logger import setup_logger
from src.network_monitor import get_monitor
from config.settings import (
    API_BASE_URL,
    API_KEY,
    UI_REFRESH_INTERVAL,
    UI_THEME,
    MAX_CPU_PERCENT,
    MAX_MEMORY_MB
)

logger = setup_logger(__name__)


class ThreatShieldApp:
    """
    Main desktop application for Threat Shield Pro
    Provides real-time security monitoring and threat detection
    """
    
    def __init__(self, root: tk.Tk):
        """
        Initialize the application
        
        Args:
            root: Tkinter root window
        """
        self.root = root
        self.root.title("Threat Shield Pro v1.0")
        self.root.geometry("600x700")
        self.root.resizable(False, False)
        
        # Set theme
        style = ttk.Style()
        style.theme_use(UI_THEME)
        
        # Initialize network monitor
        self.monitor = get_monitor()
        self.monitor.start_monitoring()
        
        # Application state
        self.is_scanning = False
        self.last_scan_time: Optional[str] = None
        self.current_threat_score = 0
        self.current_status = "SECURE"
        self.current_recommendation = "Initializing..."
        
        # Setup UI
        self._setup_ui()
        
        # Start auto-refresh
        self._schedule_refresh()
        
        logger.info("Desktop application initialized")
    
    def _setup_ui(self):
        """Setup the user interface"""
        # Main container with padding
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Title
        title_label = tk.Label(
            main_frame,
            text="🛡️ THREAT SHIELD PRO",
            font=("Arial", 20, "bold"),
            fg="#2c3e50"
        )
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # Status Indicator (Large, prominent)
        self.status_frame = tk.Frame(main_frame, bg="#27ae60", relief=tk.RAISED, borderwidth=3)
        self.status_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
        
        self.status_label = tk.Label(
            self.status_frame,
            text="🛡️ SECURE",
            font=("Arial", 24, "bold"),
            bg="#27ae60",
            fg="white",
            pady=20
        )
        self.status_label.pack(fill=tk.BOTH)
        
        # Threat Score Display
        score_frame = ttk.LabelFrame(main_frame, text="Threat Assessment", padding="10")
        score_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
        
        self.threat_score_label = tk.Label(
            score_frame,
            text="Threat Score: 0/100",
            font=("Arial", 14),
            fg="#2c3e50"
        )
        self.threat_score_label.pack()
        
        self.threat_bar = ttk.Progressbar(
            score_frame,
            length=400,
            mode='determinate',
            maximum=100
        )
        self.threat_bar.pack(pady=5)
        
        # Scan Status Panel
        scan_frame = ttk.LabelFrame(main_frame, text="Scan Status", padding="10")
        scan_frame.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
        
        self.scan_status_label = tk.Label(
            scan_frame,
            text="Status: Idle",
            font=("Arial", 11),
            fg="#7f8c8d"
        )
        self.scan_status_label.pack(anchor=tk.W)
        
        self.last_scan_label = tk.Label(
            scan_frame,
            text="Last Scan: Never",
            font=("Arial", 10),
            fg="#95a5a6"
        )
        self.last_scan_label.pack(anchor=tk.W)
        
        # Scan Button
        self.scan_button = ttk.Button(
            scan_frame,
            text="🔍 Run Security Scan",
            command=self._run_scan_async
        )
        self.scan_button.pack(pady=10)
        
        # Security Recommendations
        rec_frame = ttk.LabelFrame(main_frame, text="Security Recommendation", padding="10")
        rec_frame.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
        
        self.recommendation_label = tk.Label(
            rec_frame,
            text=self.current_recommendation,
            font=("Arial", 10),
            fg="#34495e",
            wraplength=500,
            justify=tk.LEFT
        )
        self.recommendation_label.pack(anchor=tk.W)
        
        # Resource Usage Monitor
        resource_frame = ttk.LabelFrame(main_frame, text="App Resource Usage", padding="10")
        resource_frame.grid(row=5, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
        
        self.cpu_label = tk.Label(
            resource_frame,
            text="CPU: 0.0%",
            font=("Arial", 10),
            fg="#16a085"
        )
        self.cpu_label.pack(anchor=tk.W)
        
        self.memory_label = tk.Label(
            resource_frame,
            text="Memory: 0.0 MB",
            font=("Arial", 10),
            fg="#16a085"
        )
        self.memory_label.pack(anchor=tk.W)
        
        self.efficiency_label = tk.Label(
            resource_frame,
            text="✓ Lightweight operation confirmed",
            font=("Arial", 9, "italic"),
            fg="#27ae60"
        )
        self.efficiency_label.pack(anchor=tk.W, pady=(5, 0))
        
        # Footer
        footer_label = tk.Label(
            main_frame,
            text="AI-Powered Personal Cybersecurity Guardian",
            font=("Arial", 8),
            fg="#95a5a6"
        )
        footer_label.grid(row=6, column=0, columnspan=2, pady=(20, 0))
        
        # Update resource usage immediately
        self._update_resource_usage()
    
    def _update_status_display(self, threat_score: int, is_anomaly: bool):
        """
        Update the main status indicator
        
        Args:
            threat_score: Current threat score (0-100)
            is_anomaly: Whether anomaly was detected
        """
        if threat_score >= 70:
            status_text = "⚠️ THREAT DETECTED"
            status_color = "#e74c3c"  # Red
            self.current_status = "THREAT"
        elif threat_score >= 40:
            status_text = "⚡ ELEVATED RISK"
            status_color = "#f39c12"  # Orange
            self.current_status = "ELEVATED"
        elif is_anomaly:
            status_text = "ℹ️ MINOR ANOMALY"
            status_color = "#3498db"  # Blue
            self.current_status = "ANOMALY"
        else:
            status_text = "🛡️ SECURE"
            status_color = "#27ae60"  # Green
            self.current_status = "SECURE"
        
        self.status_frame.config(bg=status_color)
        self.status_label.config(text=status_text, bg=status_color)
        
        self.current_threat_score = threat_score
        self.threat_score_label.config(text=f"Threat Score: {threat_score}/100")
        self.threat_bar['value'] = threat_score
    
    def _update_resource_usage(self):
        """Update resource usage display"""
        try:
            usage = self.monitor.get_app_resource_usage()
            cpu = usage['cpu_percent']
            memory = usage['memory_mb']
            
            self.cpu_label.config(text=f"CPU: {cpu}%")
            self.memory_label.config(text=f"Memory: {memory} MB")
            
            # Check if exceeding limits
            if cpu > MAX_CPU_PERCENT or memory > MAX_MEMORY_MB:
                self.efficiency_label.config(
                    text="⚠ Resource usage above target",
                    fg="#e67e22"
                )
            else:
                self.efficiency_label.config(
                    text="✓ Lightweight operation confirmed",
                    fg="#27ae60"
                )
        except Exception as e:
            logger.error(f"Failed to update resource usage: {e}")
    
    def _api_request(self, endpoint: str, method: str = "GET", data: dict = None) -> Optional[dict]:
        """
        Make API request to backend
        
        Args:
            endpoint: API endpoint path
            method: HTTP method (GET or POST)
            data: Request payload for POST
            
        Returns:
            Response JSON or None on error
        """
        url = f"{API_BASE_URL}{endpoint}"
        headers = {
            "X-API-Key": API_KEY,
            "Content-Type": "application/json"
        }
        
        try:
            if method == "GET":
                response = requests.get(url, headers=headers, timeout=5)
            else:
                response = requests.post(url, headers=headers, json=data, timeout=5)
            
            response.raise_for_status()
            return response.json()
        
        except requests.exceptions.ConnectionError:
            logger.error(f"Failed to connect to API at {url}")
            messagebox.showerror(
                "Connection Error",
                "Cannot connect to Threat Shield Pro backend.\n\nPlease ensure the backend server is running:\n\npython backend/main.py"
            )
            return None
        except requests.exceptions.Timeout:
            logger.error(f"API request timeout: {url}")
            return None
        except Exception as e:
            logger.error(f"API request failed: {e}")
            return None
    
    def _run_scan(self):
        """Execute security scan (runs in background thread)"""
        try:
            self.is_scanning = True
            self.scan_status_label.config(text="Status: Scanning...", fg="#3498db")
            self.scan_button.config(state=tk.DISABLED)
            
            # Get current network metrics
            scan_data = self.monitor.get_scan_data()
            
            logger.info(f"Running scan with data: {scan_data}")
            
            # Call scan API
            response = self._api_request("/api/scan", method="POST", data=scan_data)
            
            if response:
                # Update UI with results
                self.root.after(0, self._update_scan_results, response)
            else:
                self.root.after(0, self._scan_failed)
        
        except Exception as e:
            logger.error(f"Scan error: {e}")
            self.root.after(0, self._scan_failed)
        
        finally:
            self.is_scanning = False
            self.root.after(0, lambda: self.scan_button.config(state=tk.NORMAL))
    
    def _update_scan_results(self, response: dict):
        """
        Update UI with scan results
        
        Args:
            response: API response data
        """
        threat_score = response.get('threat_score', 0)
        is_anomaly = response.get('is_anomaly', False)
        recommendation = response.get('recommendation', '')
        
        # Update status display
        self._update_status_display(threat_score, is_anomaly)
        
        # Update scan status
        self.last_scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.scan_status_label.config(text="Status: Scan Complete", fg="#27ae60")
        self.last_scan_label.config(text=f"Last Scan: {self.last_scan_time}")
        
        # Update recommendation
        self.current_recommendation = recommendation
        self.recommendation_label.config(text=recommendation)
        
        logger.info(f"Scan complete: threat_score={threat_score}, status={self.current_status}")
    
    def _scan_failed(self):
        """Handle scan failure"""
        self.scan_status_label.config(text="Status: Scan Failed", fg="#e74c3c")
        messagebox.showwarning("Scan Failed", "Failed to complete security scan. Please try again.")
    
    def _run_scan_async(self):
        """Start scan in background thread"""
        if self.is_scanning:
            return
        
        scan_thread = threading.Thread(target=self._run_scan, daemon=True)
        scan_thread.start()
    
    def _fetch_recommendation(self):
        """Fetch new security recommendation"""
        response = self._api_request("/api/recommendation")
        
        if response:
            self.current_recommendation = response.get('recommendation', '')
            self.recommendation_label.config(text=self.current_recommendation)
    
    def _schedule_refresh(self):
        """Schedule periodic UI refresh"""
        # Update resource usage
        self._update_resource_usage()
        
        # Fetch new recommendation periodically
        if not self.is_scanning:
            threading.Thread(target=self._fetch_recommendation, daemon=True).start()
        
        # Schedule next refresh
        self.root.after(UI_REFRESH_INTERVAL, self._schedule_refresh)
    
    def cleanup(self):
        """Cleanup resources on exit"""
        logger.info("Shutting down application...")
        self.monitor.stop_monitoring()


def main():
    """Main entry point for the desktop application"""
    logger.info("Starting Threat Shield Pro Desktop Application")
    
    # Create main window
    root = tk.Tk()
    
    # Initialize app
    app = ThreatShieldApp(root)
    
    # Handle window close
    def on_closing():
        app.cleanup()
        root.destroy()
    
    root.protocol("WM_DELETE_WINDOW", on_closing)
    
    # Start event loop
    logger.info("Application ready")
    root.mainloop()


if __name__ == "__main__":
    main()
