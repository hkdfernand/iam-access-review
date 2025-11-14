# IAM Access Review Automation

**Author:** Fernand Havugimana  
**Purpose:** Automated Identity and Access Management (IAM) compliance review tool

## Overview

This Python tool automates the critical process of reviewing user access permissions and identifying security risks in Identity and Access Management systems. It demonstrates practical understanding of IAM governance workflows essential for roles in identity governance and compliance.

## Key Features

### 1. **Excessive Privilege Detection**
- Identifies users with more access than their role requires
- Detects privilege creep before it becomes a security risk
- Implements least-privilege principle enforcement

### 2. **Dormant Account Identification**
- Flags accounts inactive for 90+ days
- Reduces attack surface by identifying unused accounts
- Helps maintain compliance with access lifecycle policies

### 3. **Orphaned Account Detection**
- Finds accounts without proper departmental assignment
- Identifies accounts lacking managerial oversight
- Closes governance gaps in access management

### 4. **Shared Account Detection**
- Identifies potential shared credentials
- Enforces individual accountability principle
- Improves audit trail and non-repudiation

### 5. **Role-Department Mismatch**
- Verifies appropriate role assignments per department
- Detects potential insider threats
- Ensures proper segregation of duties

## Technical Capabilities Demonstrated

- **Python programming** for IAM automation
- **CSV data processing** (simulating integration with IAM systems)
- **Risk-based access assessment** methodologies
- **Compliance reporting** in JSON and CSV formats
- **Access governance** best practices
- **Security frameworks** (least privilege, segregation of duties)

## How to Use

### Prerequisites
```bash
# Python 3.7 or higher
python3 --version
```

### Running the Tool

1. **Quick Start (with sample data):**
```bash
python3 iam_access_review.py
```
The tool will automatically generate sample data and run all checks.

2. **With Your Own Data:**
Create three CSV files:
- `sample_users.csv` - User information (user_id, username, role, department, manager, privilege_level, last_login)
- `sample_roles.csv` - Role definitions (role_name, max_privilege)
- `sample_access_logs.csv` - Access logs (user_id, access_date, resource)

Then run:
```bash
python3 iam_access_review.py
```

### Output Files

The tool generates two reports:

1. **iam_compliance_report.json** - Comprehensive compliance report with:
   - Executive summary with severity breakdown
   - Detailed findings for each user
   - Actionable recommendations
   - Audit trail metadata

2. **iam_findings.csv** - Spreadsheet-friendly format for:
   - Management review
   - Remediation tracking
   - Department-level delegation

## Sample Output

```
======================================================================
IAM ACCESS REVIEW AUTOMATION TOOL
Author: Fernand Havugimana
======================================================================

[1/5] Checking for Excessive Privileges...
   Found 2 users with excessive privileges

[2/5] Checking for Dormant Accounts (>90 days inactive)...
   Found 3 dormant accounts

[3/5] Checking for Orphaned Accounts...
   Found 2 governance gaps

[4/5] Checking for Shared Accounts...
   Found 1 potential shared accounts

[5/5] Checking for Role-Department Mismatches...
   Found 0 role mismatches

======================================================================
EXECUTIVE SUMMARY
======================================================================
Total Users Reviewed: 8
Total Findings: 12

Severity Breakdown:
  • HIGH:   6 issues
  • MEDIUM: 6 issues
```

## Real-World Applications

This tool simulates workflows used in enterprise IAM platforms like:
- **SailPoint IdentityIQ** - Access certification campaigns
- **Microsoft Identity Manager** - Access review automation
- **Okta Identity Governance** - Policy compliance checking
- **IBM Security Identity Governance** - Risk-based reviews

## IAM Concepts Demonstrated

1. **Access Certification** - Periodic review of user entitlements
2. **Least Privilege Principle** - Users have minimum necessary access
3. **Segregation of Duties** - Preventing conflicting permissions
4. **Access Lifecycle Management** - Proper provisioning/de-provisioning
5. **Risk-Based Access Control** - Prioritizing high-risk issues
6. **Audit & Compliance** - Generating audit-ready documentation

## Future Enhancements

- [ ] Integration with Active Directory (LDAP queries)
- [ ] SailPoint IdentityIQ API integration
- [ ] Machine learning for anomaly detection
- [ ] Email notifications to account owners
- [ ] Automated remediation workflows
- [ ] Dashboard visualization with Power BI
- [ ] RESTful API for integration with ITSM tools

## Skills Highlighted

- Identity and Access Management (IAM)
- Security Compliance & Risk Management
- Python automation & scripting
- Data analysis & reporting
- Security frameworks & best practices
- Process improvement & optimization

## About the Author

Fernand Havugimana is a cybersecurity professional with Google Cybersecurity Certificate and CompTIA Security+ (in progress), specializing in Identity and Access Management, security operations, and compliance. This project demonstrates practical application of IAM governance principles learned through hands-on training and real-world IT experience.

**Contact:**
- Email: hkdfernand@gmail.com
- LinkedIn: linkedin.com/in/fernand-havugimana
- GitHub: github.com/hkdfernand
- Portfolio: fernand-iam.com

---

*This project is part of a portfolio demonstrating IAM and cybersecurity capabilities for Identity Governance roles.*
