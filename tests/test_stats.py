"""
Unit tests for the statistics module.
"""

import unittest
from analyzer.parser import LogEntry
from analyzer.stats import LogStats


class TestLogStats(unittest.TestCase):
    """Test cases for LogStats class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sample_entries = [
            LogEntry('192.168.1.1', '10/Oct/2023:13:55:36', 'GET', '/api/users', 'HTTP/1.1', 200, 1234, ''),
            LogEntry('192.168.1.1', '10/Oct/2023:13:55:37', 'POST', '/api/orders', 'HTTP/1.1', 201, 567, ''),
            LogEntry('10.0.0.1', '10/Oct/2023:13:55:38', 'GET', '/api/users', 'HTTP/1.1', 200, 1234, ''),
            LogEntry('10.0.0.1', '10/Oct/2023:13:55:39', 'POST', '/login', 'HTTP/1.1', 401, 234, ''),
            LogEntry('172.16.0.1', '10/Oct/2023:13:55:40', 'GET', '/', 'HTTP/1.1', 200, 4567, ''),
            LogEntry('10.0.0.1', '10/Oct/2023:13:55:41', 'POST', '/login', 'HTTP/1.1', 401, 234, ''),
            LogEntry('192.168.1.2', '10/Oct/2023:13:55:42', 'GET', '/api/products', 'HTTP/1.1', 200, 2345, ''),
            LogEntry('192.168.1.1', '10/Oct/2023:13:55:43', 'DELETE', '/api/orders/1', 'HTTP/1.1', 204, 0, ''),
            LogEntry('10.0.0.2', '10/Oct/2023:13:55:44', 'GET', '/admin', 'HTTP/1.1', 403, 234, ''),
            LogEntry('192.168.1.1', '10/Oct/2023:13:55:45', 'GET', '/api/users', 'HTTP/1.1', 500, 1234, ''),
        ]
    
    def test_total_requests(self):
        """Test total request count."""
        stats = LogStats(self.sample_entries)
        self.assertEqual(stats.get_total_requests(), 10)
    
    def test_unique_ips(self):
        """Test unique IP count."""
        stats = LogStats(self.sample_entries)
        unique_ips = stats.get_unique_ips()
        
        self.assertEqual(len(unique_ips), 5)
        self.assertIn('192.168.1.1', unique_ips)
        self.assertIn('10.0.0.1', unique_ips)
    
    def test_unique_ip_count(self):
        """Test unique IP count method."""
        stats = LogStats(self.sample_entries)
        self.assertEqual(stats.get_unique_ip_count(), 5)
    
    def test_endpoint_stats(self):
        """Test endpoint statistics."""
        stats = LogStats(self.sample_entries)
        endpoint_stats = stats.get_endpoint_stats(top_n=5)
        
        self.assertIsInstance(endpoint_stats, list)
        self.assertGreater(len(endpoint_stats), 0)
        
        # /api/users appears 3 times
        top_endpoint = endpoint_stats[0]
        self.assertEqual(top_endpoint['endpoint'], '/api/users')
        self.assertEqual(top_endpoint['requests'], 3)
    
    def test_status_code_breakdown(self):
        """Test status code breakdown."""
        stats = LogStats(self.sample_entries)
        breakdown = stats.get_status_code_breakdown()
        
        self.assertIn('by_code', breakdown)
        self.assertIn('by_category', breakdown)
        
        by_category = breakdown['by_category']
        self.assertIn('2xx_success', by_category)
        self.assertIn('4xx_client_error', by_category)
        self.assertIn('5xx_server_error', by_category)
        
        # Should have some 2xx codes
        self.assertGreater(by_category['2xx_success'], 0)
    
    def test_method_breakdown(self):
        """Test HTTP method breakdown."""
        stats = LogStats(self.sample_entries)
        methods = stats.get_method_breakdown()
        
        self.assertIn('GET', methods)
        self.assertIn('POST', methods)
        self.assertIn('DELETE', methods)
        
        # GET appears most frequently (6 times)
        self.assertEqual(methods['GET'], 6)
    
    def test_ip_request_counts(self):
        """Test IP request counts."""
        stats = LogStats(self.sample_entries)
        ip_stats = stats.get_ip_request_counts(top_n=3)
        
        self.assertIsInstance(ip_stats, list)
        self.assertLessEqual(len(ip_stats), 3)
        
        # 192.168.1.1 has the most requests (4)
        top_ip = ip_stats[0]
        self.assertEqual(top_ip['ip'], '192.168.1.1')
        self.assertEqual(top_ip['requests'], 4)
    
    def test_detect_suspicious_ips_no_suspicious(self):
        """Test that normal traffic doesn't trigger alerts."""
        stats = LogStats(self.sample_entries)
        suspicious = stats.detect_suspicious_ips()
        
        # With our small sample, there shouldn't be suspicious IPs
        self.assertEqual(len(suspicious), 0)
    
    def test_detect_suspicious_ips_high_volume(self):
        """Test detection of high-volume suspicious IPs."""
        # Create many entries from one IP
        many_entries = [
            LogEntry('10.0.0.99', f'10/Oct/2023:13:55:{i:02d}', 'GET', f'/page{i}', 'HTTP/1.1', 200, 1234, '')
            for i in range(150)
        ]
        
        stats = LogStats(many_entries)
        suspicious = stats.detect_suspicious_ips()
        
        self.assertGreater(len(suspicious), 0)
        self.assertEqual(suspicious[0]['ip'], '10.0.0.99')
        self.assertIn('High request volume', suspicious[0]['reasons'][0])
    
    def test_detect_high_error_rates(self):
        """Test detection of high error rates."""
        stats = LogStats(self.sample_entries)
        error_analysis = stats.detect_high_error_rates()
        
        self.assertIn('overall_error_rate', error_analysis)
        self.assertIn('total_errors', error_analysis)
        self.assertIn('high_error_endpoints', error_analysis)
        
        # We have 4 errors in 10 requests = 40% error rate
        self.assertGreater(error_analysis['overall_error_rate'], 0)
    
    def test_traffic_summary(self):
        """Test traffic summary generation."""
        stats = LogStats(self.sample_entries)
        summary = stats.get_traffic_summary()
        
        self.assertIn('total_requests', summary)
        self.assertIn('unique_ips', summary)
        self.assertIn('date_range', summary)
        self.assertIn('total_bytes_transferred', summary)
        
        self.assertEqual(summary['total_requests'], 10)
        self.assertEqual(summary['unique_ips'], 5)
    
    def test_empty_entries(self):
        """Test handling of empty entries list."""
        stats = LogStats([])
        
        self.assertEqual(stats.get_total_requests(), 0)
        self.assertEqual(stats.get_unique_ip_count(), 0)
        self.assertEqual(len(stats.get_endpoint_stats()), 0)


if __name__ == '__main__':
    unittest.main()