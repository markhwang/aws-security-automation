# Security Policy

## Reporting a Vulnerability

We take security seriously. If you discover a security vulnerability in this project, please report it responsibly.

### Reporting Process

**DO NOT** create a public GitHub issue for security vulnerabilities.

Instead, please report security issues via one of these methods:

1. **GitHub Security Advisories** (Preferred)
   - Navigate to the repository's Security tab
   - Click "Report a vulnerability"
   - Fill out the vulnerability report form

2. **Email**
   - Send details to: security@example.com (replace with your email)
   - Include "AWS Security Automation Vulnerability" in the subject line
   - Encrypt sensitive information using our PGP key (optional)

### What to Include

Please provide the following information:

- **Description**: Clear description of the vulnerability
- **Impact**: Potential security impact and severity
- **Reproduction Steps**: Detailed steps to reproduce the issue
- **Proof of Concept**: Code or commands demonstrating the vulnerability
- **Affected Versions**: Which versions are affected
- **Suggested Fix**: If you have recommendations (optional)

### Example Report

```
Subject: AWS Security Automation Vulnerability - IAM Permission Bypass

Description:
The Lambda function's IAM policy allows unauthorized access to EC2 instances
without the required 'AutomatedResponse=Enabled' tag due to a condition
evaluation error.

Impact:
CRITICAL - Allows automated termination of any EC2 instance in the account,
potentially causing service disruption and data loss.

Reproduction:
1. Deploy the CloudFormation template
2. Create GuardDuty finding for instance without AutomatedResponse tag
3. Observe that instance is still terminated despite missing tag

Affected Versions:
v1.0.0 - v1.2.3

Suggested Fix:
Update IAM policy condition in cloudformation-template.yaml line 123 to use
StringEqualsIfExists instead of StringEquals.
```

## Response Timeline

We aim to respond to security reports according to the following timeline:

| Timeframe | Action |
|-----------|--------|
| 24 hours | Initial acknowledgment of report |
| 7 days | Preliminary assessment and severity classification |
| 30 days | Development of fix and security patch |
| 45 days | Public disclosure (coordinated with reporter) |

### Severity Classification

We use the Common Vulnerability Scoring System (CVSS) v3.1:

| Severity | CVSS Score | Response Time |
|----------|------------|---------------|
| Critical | 9.0 - 10.0 | 7 days |
| High | 7.0 - 8.9 | 14 days |
| Medium | 4.0 - 6.9 | 30 days |
| Low | 0.1 - 3.9 | 60 days |

## Supported Versions

Security updates are provided for the following versions:

| Version | Supported | Notes |
|---------|-----------|-------|
| 1.x.x | ✅ | Current stable release |
| 0.x.x | ❌ | Beta versions - upgrade recommended |

## Security Best Practices

### For Users

When deploying this project:

1. **Least Privilege**: Use the minimal IAM policies provided
   ```bash
   # Use deployment policy from infrastructure/iam-policies/
   aws iam create-policy --policy-document file://infrastructure/iam-policies/deployment-policy.json
   ```

2. **Secrets Management**: Never commit credentials
   ```bash
   # Use AWS Secrets Manager or Parameter Store
   aws secretsmanager create-secret \
     --name slack-webhook-url \
     --secret-string "$SLACK_WEBHOOK_URL"
   ```

3. **Network Security**: Deploy Lambda in VPC (optional)
   - Use VPC endpoints for AWS services
   - Restrict security group rules
   - Enable VPC Flow Logs

4. **Monitoring**: Enable CloudWatch alarms
   - Lambda errors and throttles
   - Unusual activity patterns
   - IAM policy changes

5. **Regular Updates**: Keep dependencies current
   ```bash
   # Check for updates
   pip list --outdated
   safety check -r lambda/requirements.txt
   ```

### For Contributors

When contributing code:

1. **Code Review**: All changes require security review
2. **Static Analysis**: Run security scanners before committing
   ```bash
   bandit -r lambda/ -f json -o bandit-report.json
   pylint lambda/guardduty_handler.py
   ```

3. **Dependency Scanning**: Check for vulnerable dependencies
   ```bash
   safety check
   ```

4. **Secret Scanning**: Ensure no secrets in commits
   ```bash
   git secrets --scan
   ```

5. **Test Coverage**: Include security test cases
   ```python
   def test_iam_permission_enforcement():
       """Verify IAM conditions are enforced"""
       # Test that untagged instances are not modified
   ```

## Known Security Considerations

### 1. IAM Permissions

**Risk**: Overly broad IAM permissions could allow unauthorized actions

**Mitigation**:
- Resource-based policies with tag conditions
- Regular IAM Access Analyzer reviews
- Principle of least privilege enforced

**Example**:
```json
{
  "Condition": {
    "StringEquals": {
      "ec2:ResourceTag/AutomatedResponse": "Enabled"
    }
  }
}
```

### 2. Secrets in Environment Variables

**Risk**: Slack webhook URL stored in Lambda environment variables

**Mitigation**:
- Environment variables encrypted at rest
- Use AWS Secrets Manager for sensitive data (recommended)
- Rotate webhook URLs regularly

**Better Approach**:
```python
import boto3

def get_slack_webhook():
    """Retrieve webhook from Secrets Manager"""
    secrets = boto3.client('secretsmanager')
    response = secrets.get_secret_value(SecretId='slack-webhook')
    return response['SecretString']
```

### 3. Lambda Execution Timeout

**Risk**: Long-running Lambda could delay incident response

**Mitigation**:
- 60-second timeout configured
- Async operations where possible
- Step Functions for complex workflows

### 4. Forensic Data Storage

**Risk**: Sensitive forensic data in S3 bucket

**Mitigation**:
- Server-side encryption (AES-256)
- Bucket versioning enabled
- MFA delete protection (optional)
- Lifecycle policies for data retention

### 5. Denial of Service

**Risk**: High volume of GuardDuty findings could exhaust Lambda concurrency

**Mitigation**:
- Reserved concurrency limits
- SQS queuing for rate limiting
- EventBridge rate limiting rules

## Compliance Standards

This project is designed to support:

- **SOC 2 Type II**: Audit logging and access controls
- **PCI-DSS**: Encryption and least privilege
- **ISO 27001**: Information security management
- **NIST CSF**: Incident response and recovery
- **GDPR**: Data protection and privacy

## Security Testing

### Automated Scans

Security scans run automatically on every commit:

```yaml
# .github/workflows/ci-cd.yml
- name: Run Bandit Security Scanner
  run: bandit -r lambda/ -f json -o bandit-report.json

- name: Check Dependencies
  run: safety check -r lambda/requirements.txt

- name: Validate CloudFormation
  run: cfn_nag_scan --input-path infrastructure/
```

### Manual Testing

Before releasing:

1. **Penetration Testing** (AWS approval required)
2. **IAM Policy Review** with AWS IAM Access Analyzer
3. **Dependency Audit** with `npm audit` and `safety`
4. **Code Review** by security-focused maintainer

## Security Contacts

- **Security Team**: security@example.com
- **Project Maintainer**: [Your GitHub username]
- **Emergency Contact**: Available via GitHub Security Advisory

## Hall of Fame

We appreciate responsible disclosure. Security researchers who report valid vulnerabilities will be acknowledged here (with permission):

- *No reports yet - be the first!*

## Additional Resources

- [AWS Security Best Practices](https://aws.amazon.com/security/best-practices/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

## Disclosure Policy

We follow **coordinated disclosure**:

1. Researcher reports vulnerability privately
2. We acknowledge and investigate
3. We develop and test a fix
4. We release the security patch
5. We publicly disclose (coordinated with researcher)
6. Researcher receives credit (optional)

**Public disclosure timeline**: 90 days after initial report (or when fix is released, whichever comes first)

## Legal

This security policy does not constitute a bug bounty program. However, we deeply appreciate security researchers' efforts and will:

- Acknowledge your contribution (with permission)
- Keep you updated on remediation progress
- Credit you in release notes (with permission)

By reporting vulnerabilities, you agree to:

- Allow reasonable time for remediation
- Not exploit vulnerabilities for malicious purposes
- Not disclose publicly before coordinated release
- Act in good faith to avoid privacy violations

---

**Last Updated**: October 2025
**Policy Version**: 1.0
