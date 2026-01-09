"""
Unit tests for the reporter module.
"""

import unittest
import json
import tempfile
import os
from analyzer.reporter import Reporter


class TestReporter(unittest.TestCase):
    """Test cases for Reporter class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sample_stats = {
            'summary': {
                'total_requests': 100,
                'unique_ips': 20,
                'total_bytes_transferred': 123456,
                'date_range': {
                    'first': '10/Oct/2023:13:55:36 +0000',
                    'last': '10/Oct/2023:14:55:36 +0000'
                }
            },
            'top_endpoints': [
                {'endpoint': '/api/users', 'requests': 30, 'percentage': 30.0},
                {'endpoint': '/api/products', 'requests': 25, 'percentage': 25.0},
                {'endpoint': '/', 'requests': 20, 'percentage': 20.0}
            ],
            'top_ips': [
                {'ip': '192.168.1.1', 'requests': 40, 'percentage': 40.0},
                {'ip': '10.0.0.1', 'requests': 30, 'percentage': 30.0}
            ],
            'status_codes': {
                'by_code': {200: 70, 404: 20, 500: 10},
                'by_category': {
                    '2xx_success': 70,
                    '3xx_redirect': 0,
                    '4xx_client_error': 20,
                    '5xx_server_error': 10,
                    'other': 0
                }
            },
            'http_methods': {
                'GET': 60,
                'POST': 30,
                'PUT': 5,
                'DELETE': 5
            },
            'suspicious_ips': [
                {
                    'ip': '10.0.0.99',
                    'total_requests': 150,
                    'error_count': 50,
                    'error_rate': 33.33,
                    'unique_endpoints': 75,
                    'reasons': ['High request volume (150 requests)', 'High error rate (33.3%)']
                }
            ],
            'error_analysis': {
                'overall_error_rate': 30.0,
                'total_errors': 30,
                'high_error_endpoints': [
                    {
                        'endpoint': '/api/broken',
                        'total_requests': 10,
                        'error_count': 9,
                        'error_rate': 90.0
                    }
                ]
            }
        }
    
    def test_reporter_initialization(self):
        """Test reporter initialization."""
        reporter = Reporter(self.sample_stats)
        
        self.assertIsNotNone(reporter.stats_data)
        self.assertIsNotNone(reporter.report_data)
    
    def test_prepare_report_data(self):
        """Test report data preparation."""
        reporter = Reporter(self.sample_stats)
        report_data = reporter.get_report_data()
        
        self.assertIn('report_metadata', report_data)
        self.assertIn('summary', report_data)
        self.assertIn('top_endpoints', report_data)
        self.assertIn('security_analysis', report_data)
        
        # Check metadata
        self.assertIn('generated_at', report_data['report_metadata'])
        self.assertIn('analyzer_version', report_data['report_metadata'])
    
    def test_save_json_report(self):
        """Test saving JSON report to file."""
        reporter = Reporter(self.sample_stats)
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json') as f:
            temp_path = f.name
        
        try:
            success = reporter.save_json_report(temp_path)
            self.assertTrue(success)
            
            # Verify file exists and contains valid JSON
            self.assertTrue(os.path.exists(temp_path))
            
            with open(temp_path, 'r') as f:
                data = json.load(f)
            
            self.assertIn('report_metadata', data)
            self.assertIn('summary', data)
            self.assertEqual(data['summary']['total_requests'], 100)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
    
    def test_save_json_report_invalid_path(self):
        """Test saving to invalid path."""
        reporter = Reporter(self.sample_stats)
        
        # Try to save to invalid directory
        success = reporter.save_json_report('/nonexistent/path/report.json')
        self.assertFalse(success)
    
    def test_print_console_report(self):
        """Test console report generation (doesn't crash)."""
        reporter = Reporter(self.sample_stats)
        
        # This should not raise any exceptions
        try:
            reporter.print_console_report()
            success = True
        except Exception:
            success = False
        
        self.assertTrue(success)
    
    def test_format_bytes(self):
        """Test byte formatting."""
        reporter = Reporter(self.sample_stats)
        
        # Test various byte sizes
        self.assertEqual(reporter._format_bytes(500), '500.00 B')
        self.assertEqual(reporter._format_bytes(1024), '1.00 KB')
        self.assertEqual(reporter._format_bytes(1024 * 1024), '1.00 MB')
        self.assertEqual(reporter._format_bytes(1024 * 1024 * 1024), '1.00 GB')
    
    def test_empty_stats(self):
        """Test reporter with empty/minimal stats."""
        empty_stats = {
            'summary': {},
            'top_endpoints': [],
            'top_ips': [],
            'status_codes': {},
            'http_methods': {},
            'suspicious_ips': [],
            'error_analysis': {}
        }
        
        reporter = Reporter(empty_stats)
        
        # Should not crash
        try:
            reporter.print_console_report()
            report_data = reporter.get_report_data()
            success = True
        except Exception:
            success = False
        
        self.assertTrue(success)
    
    def test_report_data_structure(self):
        """Test that report data has correct structure."""
        reporter = Reporter(self.sample_stats)
        report_data = reporter.get_report_data()
        
        # Check top-level keys
        required_keys = [
            'report_metadata',
            'summary',
            'top_endpoints',
            'top_ips',
            'status_codes',
            'http_methods',
            'security_analysis'
        ]
        
        for key in required_keys:
            self.assertIn(key, report_data)
        
        # Check security analysis structure
        self.assertIn('suspicious_ips', report_data['security_analysis'])
        self.assertIn('error_analysis', report_data['security_analysis'])


if __name__ == '__main__':
    unittest.main()