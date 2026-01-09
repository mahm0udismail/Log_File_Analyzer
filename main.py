#!/usr/bin/env python3
"""
Web Server Log Analyzer
Main entry point for the application.
"""

import sys
import argparse
from pathlib import Path
from analyzer import LogParser, LogStats, Reporter


def main():
    """Main function to run the log analyzer."""
    
    # Set up argument parser
    parser = argparse.ArgumentParser(
        description='Analyze web server log files and generate reports',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s logs/access.log
  %(prog)s logs/access.log -o report.json
  %(prog)s logs/access.log --top 20
  %(prog)s logs/access.log --no-console
        """
    )
    
    parser.add_argument(
        'logfile',
        help='Path to the log file to analyze'
    )
    
    parser.add_argument(
        '-o', '--output',
        default='log_analysis_report.json',
        help='Output path for JSON report (default: log_analysis_report.json)'
    )
    
    parser.add_argument(
        '--top',
        type=int,
        default=10,
        help='Number of top items to show (default: 10)'
    )
    
    parser.add_argument(
        '--no-console',
        action='store_true',
        help='Skip console output, only generate JSON report'
    )
    
    parser.add_argument(
        '--no-json',
        action='store_true',
        help='Skip JSON report generation, only show console output'
    )
    
    args = parser.parse_args()
    
    # Validate log file exists
    log_path = Path(args.logfile)
    if not log_path.exists():
        print(f"Error: Log file not found: {args.logfile}", file=sys.stderr)
        sys.exit(1)
    
    try:
        # Step 1: Parse the log file
        print(f"\n📊 Analyzing log file: {args.logfile}")
        print("=" * 80)
        
        log_parser = LogParser(args.logfile)
        entries = log_parser.parse()
        
        print(f"✓ Successfully parsed {len(entries):,} log entries")
        
        # Report parsing errors if any
        parse_errors = log_parser.get_parse_errors()
        if parse_errors:
            print(f"⚠️  Warning: {len(parse_errors)} lines could not be parsed")
        
        if not entries:
            print("Error: No valid log entries found", file=sys.stderr)
            sys.exit(1)
        
        # Step 2: Calculate statistics
        print("✓ Calculating statistics...")
        stats = LogStats(entries)
        
        # Gather all statistics
        stats_data = {
            'summary': stats.get_traffic_summary(),
            'top_endpoints': stats.get_endpoint_stats(top_n=args.top),
            'top_ips': stats.get_ip_request_counts(top_n=args.top),
            'status_codes': stats.get_status_code_breakdown(),
            'http_methods': stats.get_method_breakdown(),
            'suspicious_ips': stats.detect_suspicious_ips(),
            'error_analysis': stats.detect_high_error_rates()
        }
        
        # Step 3: Generate reports
        reporter = Reporter(stats_data)
        
        # Console output
        if not args.no_console:
            print("✓ Generating console report...")
            reporter.print_console_report()
        
        # JSON output
        if not args.no_json:
            print(f"✓ Saving JSON report to: {args.output}")
            success = reporter.save_json_report(args.output)
            
            if success:
                print(f"✓ Report saved successfully: {args.output}")
            else:
                print(f"✗ Failed to save report", file=sys.stderr)
                sys.exit(1)
        
        print("\n✅ Analysis complete!")
        
    except FileNotFoundError as e:
        print(f"Error: {str(e)}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error during analysis: {str(e)}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()