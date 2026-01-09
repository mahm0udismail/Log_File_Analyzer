"""
Reporter module for outputting analysis results.
Supports console output and JSON file export.
"""

import json
from typing import Dict, Any
from datetime import datetime


class Reporter:
    """Generate reports from log analysis results."""
    
    def __init__(self, stats_data: Dict[str, Any]):
        """
        Initialize reporter with statistics data.
        
        Args:
            stats_data: Dictionary containing all analysis results
        """
        self.stats_data = stats_data
        self.report_data = self._prepare_report_data()
    
    def _prepare_report_data(self) -> Dict[str, Any]:
        """
        Prepare structured report data.
        
        Returns:
            Dictionary with formatted report data
        """
        return {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'analyzer_version': '1.0.0'
            },
            'summary': self.stats_data.get('summary', {}),
            'top_endpoints': self.stats_data.get('top_endpoints', []),
            'top_ips': self.stats_data.get('top_ips', []),
            'status_codes': self.stats_data.get('status_codes', {}),
            'http_methods': self.stats_data.get('http_methods', {}),
            'security_analysis': {
                'suspicious_ips': self.stats_data.get('suspicious_ips', []),
                'error_analysis': self.stats_data.get('error_analysis', {})
            }
        }
    
    def print_console_report(self):
        """Print a formatted report to console."""
        print("\n" + "=" * 80)
        print("WEB SERVER LOG ANALYSIS REPORT".center(80))
        print("=" * 80)
        
        # Summary section
        self._print_section("SUMMARY", self._format_summary())
        
        # Top endpoints
        self._print_section("TOP 10 ENDPOINTS", self._format_top_endpoints())
        
        # Top IPs
        self._print_section("TOP 10 IP ADDRESSES", self._format_top_ips())
        
        # Status codes
        self._print_section("HTTP STATUS CODE BREAKDOWN", self._format_status_codes())
        
        # HTTP methods
        self._print_section("HTTP METHOD BREAKDOWN", self._format_http_methods())
        
        # Security analysis
        self._print_section("SECURITY ANALYSIS", self._format_security_analysis())
        
        print("=" * 80 + "\n")
    
    def _print_section(self, title: str, content: str):
        """Print a report section with formatting."""
        print(f"\n{title}")
        print("-" * 80)
        print(content)
    
    def _format_summary(self) -> str:
        """Format summary section."""
        summary = self.stats_data.get('summary', {})
        
        lines = [
            f"Total Requests: {summary.get('total_requests', 0):,}",
            f"Unique IP Addresses: {summary.get('unique_ips', 0):,}",
            f"Total Bytes Transferred: {self._format_bytes(summary.get('total_bytes_transferred', 0))}",
        ]
        
        date_range = summary.get('date_range', {})
        if date_range.get('first') and date_range.get('last'):
            lines.append(f"Time Range: {date_range['first']} to {date_range['last']}")
        
        return "\n".join(lines)
    
    def _format_top_endpoints(self) -> str:
        """Format top endpoints section."""
        endpoints = self.stats_data.get('top_endpoints', [])
        
        if not endpoints:
            return "No endpoint data available."
        
        lines = []
        for i, endpoint in enumerate(endpoints, 1):
            lines.append(
                f"{i:2d}. {endpoint['endpoint']:<50} "
                f"{endpoint['requests']:>6,} requests ({endpoint['percentage']:>5.2f}%)"
            )
        
        return "\n".join(lines)
    
    def _format_top_ips(self) -> str:
        """Format top IPs section."""
        ips = self.stats_data.get('top_ips', [])
        
        if not ips:
            return "No IP data available."
        
        lines = []
        for i, ip_data in enumerate(ips, 1):
            lines.append(
                f"{i:2d}. {ip_data['ip']:<20} "
                f"{ip_data['requests']:>6,} requests ({ip_data['percentage']:>5.2f}%)"
            )
        
        return "\n".join(lines)
    
    def _format_status_codes(self) -> str:
        """Format status codes section."""
        status_data = self.stats_data.get('status_codes', {})
        
        if not status_data:
            return "No status code data available."
        
        lines = []
        
        # Category breakdown
        categories = status_data.get('by_category', {})
        lines.append("By Category:")
        for category, count in categories.items():
            percentage = (count / self.stats_data['summary']['total_requests'] * 100) if count > 0 else 0
            lines.append(f"  {category:<20} {count:>6,} ({percentage:>5.2f}%)")
        
        # Top specific codes
        lines.append("\nTop Status Codes:")
        by_code = status_data.get('by_code', {})
        for status, count in sorted(by_code.items(), key=lambda x: x[1], reverse=True)[:10]:
            percentage = (count / self.stats_data['summary']['total_requests'] * 100) if count > 0 else 0
            lines.append(f"  {status} {count:>6,} ({percentage:>5.2f}%)")
        
        return "\n".join(lines)
    
    def _format_http_methods(self) -> str:
        """Format HTTP methods section."""
        methods = self.stats_data.get('http_methods', {})
        
        if not methods:
            return "No HTTP method data available."
        
        lines = []
        total = sum(methods.values())
        
        for method, count in sorted(methods.items(), key=lambda x: x[1], reverse=True):
            percentage = (count / total * 100) if total > 0 else 0
            lines.append(f"{method:<10} {count:>6,} ({percentage:>5.2f}%)")
        
        return "\n".join(lines)
    
    def _format_security_analysis(self) -> str:
        """Format security analysis section."""
        lines = []
        
        # Error analysis
        error_analysis = self.stats_data.get('error_analysis', {})
        overall_error_rate = error_analysis.get('overall_error_rate', 0)
        total_errors = error_analysis.get('total_errors', 0)
        
        lines.append(f"Overall Error Rate: {overall_error_rate:.2f}% ({total_errors:,} errors)")
        
        # High error endpoints
        high_error_endpoints = error_analysis.get('high_error_endpoints', [])
        if high_error_endpoints:
            lines.append(f"\n⚠️  HIGH ERROR RATE ENDPOINTS ({len(high_error_endpoints)} found):")
            for endpoint in high_error_endpoints[:5]:
                lines.append(
                    f"  • {endpoint['endpoint']:<50} "
                    f"{endpoint['error_rate']:>5.2f}% error rate "
                    f"({endpoint['error_count']}/{endpoint['total_requests']})"
                )
        else:
            lines.append("\n✓ No endpoints with high error rates detected.")
        
        # Suspicious IPs
        suspicious_ips = self.stats_data.get('suspicious_ips', [])
        if suspicious_ips:
            lines.append(f"\n⚠️  SUSPICIOUS IP ACTIVITY ({len(suspicious_ips)} IPs flagged):")
            for ip_data in suspicious_ips[:5]:
                lines.append(f"\n  IP: {ip_data['ip']}")
                lines.append(f"    Requests: {ip_data['total_requests']:,}")
                lines.append(f"    Error Rate: {ip_data['error_rate']:.2f}%")
                lines.append(f"    Unique Endpoints: {ip_data['unique_endpoints']}")
                lines.append(f"    Reasons: {', '.join(ip_data['reasons'])}")
        else:
            lines.append("\n✓ No suspicious IP activity detected.")
        
        return "\n".join(lines)
    
    def _format_bytes(self, bytes_count: int) -> str:
        """Format bytes into human-readable format."""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_count < 1024.0:
                return f"{bytes_count:.2f} {unit}"
            bytes_count /= 1024.0
        return f"{bytes_count:.2f} PB"
    
    def save_json_report(self, output_path: str) -> bool:
        """
        Save report as JSON file.
        
        Args:
            output_path: Path where JSON report should be saved
        
        Returns:
            True if successful, False otherwise
        """
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(self.report_data, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"Error saving JSON report: {str(e)}")
            return False
    
    def get_report_data(self) -> Dict[str, Any]:
        """
        Get the raw report data.
        
        Returns:
            Dictionary with report data
        """
        return self.report_data
