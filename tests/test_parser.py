"""
Unit tests for the log parser module.
"""

import unittest
import tempfile
import os
from analyzer.parser import LogParser, LogEntry


class TestLogParser(unittest.TestCase):
    """Test cases for LogParser class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.valid_log_lines = [
            '192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234',
            '10.0.0.1 - - [10/Oct/2023:13:55:37 +0000] "POST /login HTTP/1.1" 401 567',
            '172.16.0.5 - - [10/Oct/2023:13:55:39 +0000] "GET / HTTP/1.1" 200 4567',
        ]
        
        self.invalid_log_lines = [
            'This is not a valid log line',
            '192.168.1.1 incomplete log',
        ]
    
    def test_parse_valid_log_line(self):
        """Test parsing a valid log line."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            f.write(self.valid_log_lines[0] + '\n')
            temp_path = f.name
        
        try:
            parser = LogParser(temp_path)
            entries = parser.parse()
            
            self.assertEqual(len(entries), 1)
            entry = entries[0]
            
            self.assertEqual(entry.ip, '192.168.1.1')
            self.assertEqual(entry.method, 'GET')
            self.assertEqual(entry.endpoint, '/api/users')
            self.assertEqual(entry.protocol, 'HTTP/1.1')
            self.assertEqual(entry.status, 200)
            self.assertEqual(entry.size, 1234)
        finally:
            os.unlink(temp_path)
    
    def test_parse_multiple_lines(self):
        """Test parsing multiple log lines."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            for line in self.valid_log_lines:
                f.write(line + '\n')
            temp_path = f.name
        
        try:
            parser = LogParser(temp_path)
            entries = parser.parse()
            
            self.assertEqual(len(entries), 3)
            self.assertEqual(entries[0].ip, '192.168.1.1')
            self.assertEqual(entries[1].ip, '10.0.0.1')
            self.assertEqual(entries[2].ip, '172.16.0.5')
        finally:
            os.unlink(temp_path)
    
    def test_parse_invalid_lines(self):
        """Test that invalid lines are tracked as errors."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            for line in self.invalid_log_lines:
                f.write(line + '\n')
            temp_path = f.name
        
        try:
            parser = LogParser(temp_path)
            entries = parser.parse()
            errors = parser.get_parse_errors()
            
            self.assertEqual(len(entries), 0)
            self.assertEqual(len(errors), 2)
        finally:
            os.unlink(temp_path)
    
    def test_parse_mixed_valid_invalid(self):
        """Test parsing mixed valid and invalid lines."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            f.write(self.valid_log_lines[0] + '\n')
            f.write(self.invalid_log_lines[0] + '\n')
            f.write(self.valid_log_lines[1] + '\n')
            temp_path = f.name
        
        try:
            parser = LogParser(temp_path)
            entries = parser.parse()
            errors = parser.get_parse_errors()
            
            self.assertEqual(len(entries), 2)
            self.assertEqual(len(errors), 1)
        finally:
            os.unlink(temp_path)
    
    def test_file_not_found(self):
        """Test that FileNotFoundError is raised for missing file."""
        parser = LogParser('nonexistent_file.log')
        
        with self.assertRaises(FileNotFoundError):
            parser.parse()
    
    def test_empty_file(self):
        """Test parsing an empty file."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name
        
        try:
            parser = LogParser(temp_path)
            entries = parser.parse()
            
            self.assertEqual(len(entries), 0)
        finally:
            os.unlink(temp_path)
    
    def test_comments_ignored(self):
        """Test that comment lines are ignored."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            f.write('# This is a comment\n')
            f.write(self.valid_log_lines[0] + '\n')
            f.write('# Another comment\n')
            temp_path = f.name
        
        try:
            parser = LogParser(temp_path)
            entries = parser.parse()
            
            self.assertEqual(len(entries), 1)
        finally:
            os.unlink(temp_path)
    
    def test_log_entry_representation(self):
        """Test LogEntry string representation."""
        entry = LogEntry(
            ip='192.168.1.1',
            timestamp='10/Oct/2023:13:55:36 +0000',
            method='GET',
            endpoint='/api/users',
            protocol='HTTP/1.1',
            status=200,
            size=1234,
            raw_line='test line'
        )
        
        repr_str = repr(entry)
        self.assertIn('192.168.1.1', repr_str)
        self.assertIn('200', repr_str)
        self.assertIn('/api/users', repr_str)


if __name__ == '__main__':
    unittest.main()
