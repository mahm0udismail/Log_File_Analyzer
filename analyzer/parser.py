"""
Log file parser module for web server access logs.
Supports Apache/Nginx common log format.
"""

import re
from datetime import datetime
from typing import List, Dict, Optional


class LogEntry:
    """Represents a single log entry."""
    
    def __init__(self, ip: str, timestamp: str, method: str, endpoint: str, 
                 protocol: str, status: int, size: int, raw_line: str):
        self.ip = ip
        self.timestamp = timestamp
        self.method = method
        self.endpoint = endpoint
        self.protocol = protocol
        self.status = status
        self.size = size
        self.raw_line = raw_line
    
    def __repr__(self):
        return f"LogEntry(ip={self.ip}, status={self.status}, endpoint={self.endpoint})"


class LogParser:
    """Parser for web server access logs."""
    
    # Regular expression pattern for Apache/Nginx common log format
    LOG_PATTERN = re.compile(
        r'(?P<ip>[\d\.]+)\s+'
        r'(?P<ident>-|\S+)\s+'
        r'(?P<user>-|\S+)\s+'
        r'\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>\S+)\s+(?P<endpoint>\S+)\s+(?P<protocol>[^"]+)"\s+'
        r'(?P<status>\d{3})\s+'
        r'(?P<size>\d+|-)'
    )
    
    def __init__(self, log_file_path: str):
        """
        Initialize the parser with a log file path.
        
        Args:
            log_file_path: Path to the log file to parse
        """
        self.log_file_path = log_file_path
        self.entries: List[LogEntry] = []
        self.parse_errors: List[Dict] = []
    
    def parse(self) -> List[LogEntry]:
        """
        Parse the log file and return a list of LogEntry objects.
        
        Returns:
            List of LogEntry objects
        
        Raises:
            FileNotFoundError: If the log file doesn't exist
        """
        self.entries = []
        self.parse_errors = []
        
        try:
            with open(self.log_file_path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    entry = self._parse_line(line, line_num)
                    if entry:
                        self.entries.append(entry)
        
        except FileNotFoundError:
            raise FileNotFoundError(f"Log file not found: {self.log_file_path}")
        except Exception as e:
            raise Exception(f"Error reading log file: {str(e)}")
        
        return self.entries
    
    def _parse_line(self, line: str, line_num: int) -> Optional[LogEntry]:
        """
        Parse a single log line.
        
        Args:
            line: The log line to parse
            line_num: Line number for error reporting
        
        Returns:
            LogEntry object or None if parsing fails
        """
        match = self.LOG_PATTERN.match(line)
        
        if not match:
            self.parse_errors.append({
                'line_number': line_num,
                'line': line,
                'error': 'Failed to match log pattern'
            })
            return None
        
        try:
            data = match.groupdict()
            
            # Convert size to int, handle '-' as 0
            size = 0 if data['size'] == '-' else int(data['size'])
            
            entry = LogEntry(
                ip=data['ip'],
                timestamp=data['timestamp'],
                method=data['method'],
                endpoint=data['endpoint'],
                protocol=data['protocol'],
                status=int(data['status']),
                size=size,
                raw_line=line
            )
            
            return entry
        
        except Exception as e:
            self.parse_errors.append({
                'line_number': line_num,
                'line': line,
                'error': str(e)
            })
            return None
    
    def get_parse_errors(self) -> List[Dict]:
        """
        Get list of parsing errors encountered.
        
        Returns:
            List of error dictionaries
        """
        return self.parse_errors
