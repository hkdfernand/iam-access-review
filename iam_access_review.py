#!/usr/bin/env python3
"""
IAM Access Review Automation Tool
Author: Fernand Havugimana
Purpose: Automated user access review and compliance reporting for Identity Governance

This tool demonstrates practical understanding of:
- Access review workflows
- Privilege escalation detection
- Dormant account identification
- Compliance reporting
- Risk-based access assessment
"""

import csv
import json
from datetime import datetime, timedelta
from collections import defaultdict
import os

class IAMAccessReviewer:
    """
    Automates the review of user access permissions and generates compliance reports.
    Key features:
    - Identifies users with excessive privileges
    - Detects dormant/inactive accounts
    - Flags access violations
    - Generates audit-ready reports
    """
    
    def __init__(self, users_file, roles_file, access_logs_file):
        self.users = self.load_csv(users_file)
        self.roles = self.load_csv(roles_file)
        self.access_logs = self.load_csv(access_logs_file)
        self.findings = []
        
    def load_csv(self, filename):
        """Load data from CSV file"""
        try:
            with open(filename, 'r') as f:
                return list(csv.DictReader(f))
        except FileNotFoundError:
            print(f"Warning: {filename} not found. Using empty dataset.")
            return []
    
    def check_excessive_privileges(self):
        """
        Identify users with more privileges than their role requires.
        This simulates checking for privilege creep - a common IAM risk.
        """
        print("\n[1/5] Checking for Excessive Privileges...")
        
        # Define standard role privilege levels
        role_privilege_map = {
            'employee': 1,
            'team_lead': 2,
            'manager': 3,
            'director': 4,
            'admin': 5
        }
        
        for user in self.users:
            user_role = user.get('role', '').lower()
            assigned_privileges = int(user.get('privilege_level', 1))
            expected_privilege = role_privilege_map.get(user_role, 1)
            
            if assigned_privileges > expected_privilege + 1:
                severity = 'HIGH' if assigned_privileges > expected_privilege + 2 else 'MEDIUM'
                self.findings.append({
                    'user_id': user.get('user_id'),
                    'username': user.get('username'),
                    'finding': 'Excessive Privileges',
                    'severity': severity,
                    'details': f"User has privilege level {assigned_privileges}, expected {expected_privilege} for role '{user_role}'",
                    'recommendation': 'Review and right-size access privileges to match job role'
                })
        
        print(f"   Found {len([f for f in self.findings if f['finding'] == 'Excessive Privileges'])} users with excessive privileges")
    
    def check_dormant_accounts(self, days_threshold=90):
        """
        Identify accounts that haven't been used recently.
        Dormant accounts are security risks and compliance violations.
        """
        print(f"\n[2/5] Checking for Dormant Accounts (>{days_threshold} days inactive)...")
        
        cutoff_date = datetime.now() - timedelta(days=days_threshold)
        
        for user in self.users:
            last_login_str = user.get('last_login', '')
            if not last_login_str:
                severity = 'HIGH'
                self.findings.append({
                    'user_id': user.get('user_id'),
                    'username': user.get('username'),
                    'finding': 'Dormant Account',
                    'severity': severity,
                    'details': 'No login activity recorded',
                    'recommendation': 'Disable account and review access requirements'
                })
            else:
                try:
                    last_login = datetime.strptime(last_login_str, '%Y-%m-%d')
                    if last_login < cutoff_date:
                        days_inactive = (datetime.now() - last_login).days
                        severity = 'HIGH' if days_inactive > 180 else 'MEDIUM'
                        self.findings.append({
                            'user_id': user.get('user_id'),
                            'username': user.get('username'),
                            'finding': 'Dormant Account',
                            'severity': severity,
                            'details': f'Last login: {last_login_str} ({days_inactive} days ago)',
                            'recommendation': 'Review account necessity and consider disabling'
                        })
                except ValueError:
                    pass
        
        print(f"   Found {len([f for f in self.findings if f['finding'] == 'Dormant Account'])} dormant accounts")
    
    def check_orphaned_accounts(self):
        """
        Identify accounts without proper departmental assignment.
        These represent gaps in access governance.
        """
        print("\n[3/5] Checking for Orphaned Accounts...")
        
        for user in self.users:
            department = user.get('department', '').strip()
            manager = user.get('manager', '').strip()
            
            if not department or department.lower() == 'unknown':
                self.findings.append({
                    'user_id': user.get('user_id'),
                    'username': user.get('username'),
                    'finding': 'Orphaned Account',
                    'severity': 'MEDIUM',
                    'details': 'No department assignment',
                    'recommendation': 'Assign to appropriate department and manager'
                })
            
            if not manager or manager.lower() == 'none':
                self.findings.append({
                    'user_id': user.get('user_id'),
                    'username': user.get('username'),
                    'finding': 'No Manager Assignment',
                    'severity': 'MEDIUM',
                    'details': 'Account lacks proper managerial oversight',
                    'recommendation': 'Assign account owner/manager for access reviews'
                })
        
        print(f"   Found {len([f for f in self.findings if f['finding'] in ['Orphaned Account', 'No Manager Assignment']])} governance gaps")
    
    def check_shared_accounts(self):
        """
        Detect potential shared accounts (multiple users, same username pattern).
        Shared accounts violate IAM best practices and compliance requirements.
        """
        print("\n[4/5] Checking for Shared Accounts...")
        
        # Look for generic account names that suggest sharing
        shared_patterns = ['admin', 'shared', 'team', 'generic', 'service', 'test']
        
        for user in self.users:
            username = user.get('username', '').lower()
            
            for pattern in shared_patterns:
                if pattern in username and not username.startswith('service_'):
                    self.findings.append({
                        'user_id': user.get('user_id'),
                        'username': user.get('username'),
                        'finding': 'Potential Shared Account',
                        'severity': 'HIGH',
                        'details': f'Account name suggests shared usage (contains "{pattern}")',
                        'recommendation': 'Create individual accounts with RBAC; disable shared account'
                    })
                    break
        
        print(f"   Found {len([f for f in self.findings if f['finding'] == 'Potential Shared Account'])} potential shared accounts")
    
    def check_role_violations(self):
        """
        Verify users have appropriate roles for their department.
        Detects potential insider threats or misconfigured access.
        """
        print("\n[5/5] Checking for Role-Department Mismatches...")
        
        # Define expected roles per department
        dept_role_map = {
            'IT': ['employee', 'team_lead', 'manager', 'admin'],
            'Finance': ['employee', 'team_lead', 'manager'],
            'HR': ['employee', 'team_lead', 'manager'],
            'Engineering': ['employee', 'team_lead', 'manager'],
            'Sales': ['employee', 'team_lead', 'manager']
        }
        
        for user in self.users:
            dept = user.get('department', '')
            role = user.get('role', '').lower()
            
            if dept in dept_role_map:
                allowed_roles = dept_role_map[dept]
                if role not in allowed_roles:
                    self.findings.append({
                        'user_id': user.get('user_id'),
                        'username': user.get('username'),
                        'finding': 'Role-Department Mismatch',
                        'severity': 'MEDIUM',
                        'details': f'{dept} department user has unusual role: {role}',
                        'recommendation': 'Verify role assignment is appropriate for department'
                    })
        
        print(f"   Found {len([f for f in self.findings if f['finding'] == 'Role-Department Mismatch'])} role mismatches")
    
    def generate_compliance_report(self, output_file='compliance_report.json'):
        """
        Generate comprehensive JSON compliance report.
        Report format suitable for audit submission and management review.
        """
        print("\n" + "="*70)
        print("GENERATING COMPLIANCE REPORT")
        print("="*70)
        
        # Categorize findings by severity
        severity_summary = defaultdict(int)
        finding_summary = defaultdict(int)
        
        for finding in self.findings:
            severity_summary[finding['severity']] += 1
            finding_summary[finding['finding']] += 1
        
        report = {
            'report_metadata': {
                'generated_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'total_users_reviewed': len(self.users),
                'total_findings': len(self.findings),
                'report_type': 'Quarterly IAM Access Review'
            },
            'executive_summary': {
                'critical_issues': severity_summary.get('CRITICAL', 0),
                'high_severity': severity_summary.get('HIGH', 0),
                'medium_severity': severity_summary.get('MEDIUM', 0),
                'low_severity': severity_summary.get('LOW', 0),
                'finding_breakdown': dict(finding_summary)
            },
            'detailed_findings': self.findings,
            'recommendations': self.generate_recommendations()
        }
        
        # Save to JSON
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n✓ Compliance report saved to: {output_file}")
        
        # Print executive summary to console
        print("\n" + "="*70)
        print("EXECUTIVE SUMMARY")
        print("="*70)
        print(f"Total Users Reviewed: {len(self.users)}")
        print(f"Total Findings: {len(self.findings)}")
        print(f"\nSeverity Breakdown:")
        print(f"  • HIGH:   {severity_summary.get('HIGH', 0)} issues")
        print(f"  • MEDIUM: {severity_summary.get('MEDIUM', 0)} issues")
        print(f"  • LOW:    {severity_summary.get('LOW', 0)} issues")
        print(f"\nFinding Categories:")
        for finding_type, count in finding_summary.items():
            print(f"  • {finding_type}: {count}")
        
        return report
    
    def generate_recommendations(self):
        """Generate actionable recommendations based on findings"""
        recommendations = []
        
        severity_counts = defaultdict(int)
        for finding in self.findings:
            severity_counts[finding['severity']] += 1
        
        if severity_counts.get('HIGH', 0) > 0:
            recommendations.append({
                'priority': 'IMMEDIATE',
                'action': 'Address all HIGH severity findings within 7 days',
                'rationale': 'High-risk issues pose immediate security and compliance threats'
            })
        
        if len([f for f in self.findings if f['finding'] == 'Dormant Account']) > 5:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Implement automated dormant account detection and disabling',
                'rationale': 'Multiple dormant accounts indicate weak access lifecycle management'
            })
        
        if len([f for f in self.findings if f['finding'] == 'Excessive Privileges']) > 3:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Conduct comprehensive privilege review and implement least-privilege principle',
                'rationale': 'Privilege creep increases risk of unauthorized access'
            })
        
        recommendations.append({
            'priority': 'MEDIUM',
            'action': 'Schedule quarterly access reviews with department managers',
            'rationale': 'Regular reviews prevent accumulation of unnecessary access'
        })
        
        recommendations.append({
            'priority': 'MEDIUM',
            'action': 'Implement automated access certification workflow',
            'rationale': 'Automation improves review efficiency and compliance documentation'
        })
        
        return recommendations
    
    def export_csv_report(self, output_file='findings_report.csv'):
        """Export findings to CSV for easy review by management"""
        if not self.findings:
            print("No findings to export")
            return
        
        with open(output_file, 'w', newline='') as f:
            fieldnames = ['user_id', 'username', 'finding', 'severity', 'details', 'recommendation']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for finding in self.findings:
                writer.writerow(finding)
        
        print(f"✓ CSV report saved to: {output_file}")


def create_sample_data():
    """
    Create sample data files for demonstration.
    In production, this would connect to IAM systems (AD, SailPoint, etc.)
    """
    print("Creating sample data files...")
    
    # Sample users
    users_data = [
        {'user_id': 'USR001', 'username': 'john.doe', 'role': 'employee', 'department': 'IT', 'manager': 'jane.smith', 'privilege_level': '2', 'last_login': '2024-11-01'},
        {'user_id': 'USR002', 'username': 'jane.smith', 'role': 'manager', 'department': 'IT', 'manager': 'bob.jones', 'privilege_level': '3', 'last_login': '2024-11-04'},
        {'user_id': 'USR003', 'username': 'bob.jones', 'role': 'director', 'department': 'IT', 'manager': 'ceo', 'privilege_level': '5', 'last_login': '2024-11-03'},
        {'user_id': 'USR004', 'username': 'alice.wonder', 'role': 'employee', 'department': 'Finance', 'manager': 'jane.smith', 'privilege_level': '4', 'last_login': '2024-06-15'},
        {'user_id': 'USR005', 'username': 'shared_admin', 'role': 'admin', 'department': 'IT', 'manager': '', 'privilege_level': '5', 'last_login': '2024-10-28'},
        {'user_id': 'USR006', 'username': 'test.user', 'role': 'employee', 'department': 'Unknown', 'manager': '', 'privilege_level': '1', 'last_login': '2023-12-01'},
        {'user_id': 'USR007', 'username': 'mary.jones', 'role': 'team_lead', 'department': 'Engineering', 'manager': 'bob.jones', 'privilege_level': '2', 'last_login': '2024-11-05'},
        {'user_id': 'USR008', 'username': 'contractor1', 'role': 'employee', 'department': 'Engineering', 'manager': 'mary.jones', 'privilege_level': '1', 'last_login': '2024-03-10'},
    ]
    
    # Write users CSV
    with open('sample_users.csv', 'w', newline='') as f:
        fieldnames = ['user_id', 'username', 'role', 'department', 'manager', 'privilege_level', 'last_login']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(users_data)
    
    # Sample roles (simplified)
    roles_data = [
        {'role_name': 'employee', 'max_privilege': '1'},
        {'role_name': 'team_lead', 'max_privilege': '2'},
        {'role_name': 'manager', 'max_privilege': '3'},
        {'role_name': 'director', 'max_privilege': '4'},
        {'role_name': 'admin', 'max_privilege': '5'}
    ]
    
    with open('sample_roles.csv', 'w', newline='') as f:
        fieldnames = ['role_name', 'max_privilege']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(roles_data)
    
    # Sample access logs (simplified)
    access_logs = [
        {'user_id': 'USR001', 'access_date': '2024-11-01', 'resource': 'file_server'},
        {'user_id': 'USR002', 'access_date': '2024-11-04', 'resource': 'database'}
    ]
    
    with open('sample_access_logs.csv', 'w', newline='') as f:
        fieldnames = ['user_id', 'access_date', 'resource']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(access_logs)
    
    print("✓ Sample data files created successfully")


def main():
    """
    Main execution function
    """
    print("="*70)
    print("IAM ACCESS REVIEW AUTOMATION TOOL")
    print("Author: Fernand Havugimana")
    print("="*70)
    
    # Create sample data if files don't exist
    if not os.path.exists('sample_users.csv'):
        create_sample_data()
    
    # Initialize reviewer
    reviewer = IAMAccessReviewer(
        users_file='sample_users.csv',
        roles_file='sample_roles.csv',
        access_logs_file='sample_access_logs.csv'
    )
    
    # Run all checks
    reviewer.check_excessive_privileges()
    reviewer.check_dormant_accounts(days_threshold=90)
    reviewer.check_orphaned_accounts()
    reviewer.check_shared_accounts()
    reviewer.check_role_violations()
    
    # Generate reports
    reviewer.generate_compliance_report('iam_compliance_report.json')
    reviewer.export_csv_report('iam_findings.csv')
    
    print("\n" + "="*70)
    print("ACCESS REVIEW COMPLETE")
    print("="*70)
    print("\nReports generated:")
    print("  1. iam_compliance_report.json - Full compliance report")
    print("  2. iam_findings.csv - Detailed findings for review")
    print("\nNext Steps:")
    print("  • Review HIGH severity findings immediately")
    print("  • Schedule remediation meetings with department managers")
    print("  • Update access policies based on recommendations")
    print("="*70)


if __name__ == "__main__":
    main()
