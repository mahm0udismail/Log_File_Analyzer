"""
Statistics calculator module for log analysis.
Generates various metrics from parsed log entries.
"""

from collections import Counter, defaultdict
from typing import List, Dict, Set
from analyzer.parser import LogEntry


class LogStats:
    """Calculate statistics from log entries."""
    
    # Status code categories
    SUCCESS_CODES = range(200, 300)
    REDIRECT_CODES = range(300, 400)
    CLIENT_ERROR_CODES = range(400, 500)
    SERVER_ERROR_CODES = range(500, 600)
    
    # Threshold for suspicious activity
    SUSPICIOUS_REQUEST_THRESHOLD = 100  # requests per IP
    HIGH_ERROR_RATE_THRESHOLD = 0.20  # 20% error rate
    
    def __init__(self, entries: List[LogEntry]):
        """
        Initialize with parsed log entries.
        
        Args:
            entries: List of LogEntry objects
        """
        self.entries = entries
        self.total_requests = len(entries)
    
    def get_total_requests(self) -> int:
        """Get total number of requests."""
        return self.total_requests
    
    def get_unique_ips(self) -> Set[str]:
        """
        Get set of unique IP addresses.
        
        Returns:
            Set of unique IP addresses
        """
        return {entry.ip for entry in self.entries}
    
    def get_unique_ip_count(self) -> int:
        """Get count of unique IP addresses."""
        return len(self.get_unique_ips())
    
    def get_endpoint_stats(self, top_n: int = 10) -> List[Dict]:
        """
        Get statistics for endpoints.
        
        Args:
            top_n: Number of top endpoints to return
        
        Returns:
            List of dictionaries with endpoint statistics
        """
        endpoint_counter = Counter(entry.endpoint for entry in self.entries)
        
        stats = []
        for endpoint, count in endpoint_counter.most_common(top_n):
            stats.append({
                'endpoint': endpoint,
                'requests': count,
                'percentage': round((count / self.total_requests) * 100, 2)
            })
        
        return stats
    
    def get_status_code_breakdown(self) -> Dict:
        """
        Get breakdown of HTTP status codes.
        
        Returns:
            Dictionary with status code statistics
        """
        status_counter = Counter(entry.status for entry in self.entries)
        
        # Categorize status codes
        breakdown = {
            'by_code': dict(status_counter.most_common()),
            'by_category': {
                '2xx_success': 0,
                '3xx_redirect': 0,
                '4xx_client_error': 0,
                '5xx_server_error': 0,
                'other': 0
            }
        }
        
        for status, count in status_counter.items():
            if status in self.SUCCESS_CODES:
                breakdown['by_category']['2xx_success'] += count
            elif status in self.REDIRECT_CODES:
                breakdown['by_category']['3xx_redirect'] += count
            elif status in self.CLIENT_ERROR_CODES:
                breakdown['by_category']['4xx_client_error'] += count
            elif status in self.SERVER_ERROR_CODES:
                breakdown['by_category']['5xx_server_error'] += count
            else:
                breakdown['by_category']['other'] += count
        
        return breakdown
    
    def get_method_breakdown(self) -> Dict[str, int]:
        """
        Get breakdown of HTTP methods.
        
        Returns:
            Dictionary of method counts
        """
        method_counter = Counter(entry.method for entry in self.entries)
        return dict(method_counter.most_common())
    
    def get_ip_request_counts(self, top_n: int = 10) -> List[Dict]:
        """
        Get request counts per IP address.
        
        Args:
            top_n: Number of top IPs to return
        
        Returns:
            List of dictionaries with IP statistics
        """
        ip_counter = Counter(entry.ip for entry in self.entries)
        
        stats = []
        for ip, count in ip_counter.most_common(top_n):
            stats.append({
                'ip': ip,
                'requests': count,
                'percentage': round((count / self.total_requests) * 100, 2)
            })
        
        return stats
    
    def detect_suspicious_ips(self) -> List[Dict]:
        """
        Detect suspicious IP activity based on request volume and error rates.
        
        Returns:
            List of suspicious IP dictionaries
        """
        ip_stats = defaultdict(lambda: {'total': 0, 'errors': 0, 'endpoints': set()})
        
        for entry in self.entries:
            ip_stats[entry.ip]['total'] += 1
            ip_stats[entry.ip]['endpoints'].add(entry.endpoint)
            
            if entry.status >= 400:
                ip_stats[entry.ip]['errors'] += 1
        
        suspicious = []
        
        for ip, stats in ip_stats.items():
            error_rate = stats['errors'] / stats['total'] if stats['total'] > 0 else 0
            
            reasons = []
            
            # High volume of requests
            if stats['total'] > self.SUSPICIOUS_REQUEST_THRESHOLD:
                reasons.append(f"High request volume ({stats['total']} requests)")
            
            # High error rate
            if error_rate > self.HIGH_ERROR_RATE_THRESHOLD and stats['total'] > 10:
                reasons.append(f"High error rate ({error_rate:.1%})")
            
            # Scanning multiple endpoints
            if len(stats['endpoints']) > 50:
                reasons.append(f"Scanning behavior ({len(stats['endpoints'])} unique endpoints)")
            
            if reasons:
                suspicious.append({
                    'ip': ip,
                    'total_requests': stats['total'],
                    'error_count': stats['errors'],
                    'error_rate': round(error_rate * 100, 2),
                    'unique_endpoints': len(stats['endpoints']),
                    'reasons': reasons
                })
        
        return sorted(suspicious, key=lambda x: x['total_requests'], reverse=True)
    
    def detect_high_error_rates(self) -> Dict:
        """
        Detect endpoints with high error rates.
        
        Returns:
            Dictionary with error rate analysis
        """
        endpoint_stats = defaultdict(lambda: {'total': 0, 'errors': 0})
        
        for entry in self.entries:
            endpoint_stats[entry.endpoint]['total'] += 1
            if entry.status >= 400:
                endpoint_stats[entry.endpoint]['errors'] += 1
        
        high_error_endpoints = []
        
        for endpoint, stats in endpoint_stats.items():
            error_rate = stats['errors'] / stats['total'] if stats['total'] > 0 else 0
            
            if error_rate > self.HIGH_ERROR_RATE_THRESHOLD and stats['total'] > 5:
                high_error_endpoints.append({
                    'endpoint': endpoint,
                    'total_requests': stats['total'],
                    'error_count': stats['errors'],
                    'error_rate': round(error_rate * 100, 2)
                })
        
        # Calculate overall error rate
        total_errors = sum(1 for entry in self.entries if entry.status >= 400)
        overall_error_rate = (total_errors / self.total_requests * 100) if self.total_requests > 0 else 0
        
        return {
            'overall_error_rate': round(overall_error_rate, 2),
            'total_errors': total_errors,
            'high_error_endpoints': sorted(
                high_error_endpoints, 
                key=lambda x: x['error_rate'], 
                reverse=True
            )
        }
    
    def get_traffic_summary(self) -> Dict:
        """
        Get a comprehensive traffic summary.
        
        Returns:
            Dictionary with overall traffic statistics
        """
        return {
            'total_requests': self.total_requests,
            'unique_ips': self.get_unique_ip_count(),
            'date_range': self._get_date_range(),
            'total_bytes_transferred': sum(entry.size for entry in self.entries)
        }
    
    def _get_date_range(self) -> Dict:
        """
        Get the date range of log entries.
        
        Returns:
            Dictionary with first and last timestamps
        """
        if not self.entries:
            return {'first': None, 'last': None}
        
        timestamps = [entry.timestamp for entry in self.entries]
        return {
            'first': timestamps[0] if timestamps else None,
            'last': timestamps[-1] if timestamps else None
        }
