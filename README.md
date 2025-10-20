# AWS Security Automation - GuardDuty Incident Response

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![AWS](https://img.shields.io/badge/AWS-GuardDuty%20%7C%20Lambda%20%7C%20EventBridge-orange.svg)](https://aws.amazon.com/)
[![Code Coverage](https://img.shields.io/badge/coverage-85%25-green.svg)](tests/)
[![Security](https://img.shields.io/badge/security-bandit%20%7C%20safety-green.svg)](SECURITY.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**Automated threat detection and response system for AWS environments using GuardDuty, EventBridge, and Lambda.**

> **Portfolio Project**: This repository demonstrates enterprise-grade AWS security automation, incident response orchestration, and DevSecOps best practices. Perfect for showcasing cloud security engineering skills.

## 🎯 Overview

This project demonstrates enterprise-grade security automation by automatically detecting, analyzing, and responding to security threats in AWS environments. Built with scalability and real-world incident response workflows in mind.

## 🏗️ Architecture

```
GuardDuty Finding → EventBridge → Lambda Function → Slack Alert + Automated Response
```

**Key Components:**
- **GuardDuty**: Threat detection and security monitoring
- **EventBridge**: Event-driven automation trigger
- **Lambda**: Serverless incident processing and response
- **Slack Integration**: Real-time team notifications
- **CloudTrail**: Forensic data collection and analysis

## 🚀 Features

### Automated Detection
- **High-severity finding filtering** (severity ≥ 7.0)
- **MITRE ATT&CK technique mapping**
- **Real-time threat intelligence enrichment**

### Intelligent Response
- **EC2 instance quarantine** for compromised resources
- **Automated forensic snapshot creation**
- **Security group isolation** with traffic blocking
- **Cross-account alert routing**

### Team Collaboration
- **Slack incident channels** with context and timeline
- **Stakeholder notification** based on finding type
- **Integration with existing ITSM workflows**

## 📊 Business Impact

- **MTTR Reduction**: From hours to minutes for critical findings
- **24/7 Coverage**: Automated response outside business hours
- **Scalability**: Handles enterprise-level finding volumes
- **Cost Optimization**: Serverless architecture with pay-per-use model

## 🛠️ Technical Implementation

### Core Technologies
- **Python 3.11** - Lambda runtime and automation logic
- **AWS EventBridge** - Event routing and filtering
- **boto3** - AWS SDK for infrastructure automation
- **CloudFormation** - Infrastructure as Code deployment

### Security Best Practices
- **Least privilege IAM policies**
- **Encrypted environment variables**
- **VPC endpoint communication**
- **CloudTrail audit logging**

## 📈 Metrics & Monitoring

The system tracks key security operations metrics:

- **Alert Volume**: Daily/weekly finding trends
- **Response Time**: Time from detection to action
- **False Positive Rate**: Tuning effectiveness
- **Remediation Success**: Automated fix completion rates

## 🚦 Quick Start

### Prerequisites
- AWS CLI configured with appropriate permissions
- Python 3.11+
- Slack workspace and webhook URL

### 1. Deploy Infrastructure
```bash
# Deploy using CloudFormation
aws cloudformation deploy \
  --template-file infrastructure/cloudformation_template.yaml \
  --stack-name security-automation \
  --capabilities CAPABILITY_IAM
```

### 2. Configure Lambda Function
```bash
# Package and deploy Lambda
cd lambda/
pip install -r requirements.txt -t .
zip -r ../security-automation.zip .
aws lambda update-function-code \
  --function-name guardduty-handler \
  --zip-file fileb://../security-automation.zip
```

### 3. Test with Sample Data
```bash
# Send test GuardDuty event
aws events put-events \
  --entries file://examples/sample_guardduty_events.json
```

## 🧪 Testing Strategy

### Unit Tests
- Lambda function logic validation
- Event parsing and filtering
- Error handling scenarios

### Integration Tests
- End-to-end workflow validation
- External service integration
- Performance under load

### Security Tests
- IAM permission verification
- Data encryption validation
- Threat model coverage

## 📋 Use Cases

### Enterprise Security Operations
- **Fortune 500 security teams** managing thousands of AWS resources
- **Multi-account environments** requiring centralized monitoring
- **Compliance-heavy industries** needing audit trails

### Real-World Scenarios
- **Cryptocurrency mining detection** → Instance termination
- **Data exfiltration attempts** → Network isolation
- **Privilege escalation** → Account suspension + forensics

## 🔧 Customization

### Adding New Response Actions
```python
# Example: Custom response for specific threat types
def handle_cryptocurrency_mining(finding):
    instance_id = extract_instance_id(finding)
    create_forensic_snapshot(instance_id)
    terminate_instance(instance_id)
    alert_finance_team(finding)
```

### Integration Examples
- **JIRA ticket creation** for incident tracking
- **ServiceNow integration** for enterprise workflows
- **PagerDuty escalation** for critical findings

## 📚 Documentation

- [**Setup Guide**](docs/setup_guide.md) - Detailed deployment instructions
- [**Testing Guide**](docs/testing_guide.md) - Validation and troubleshooting
- [**Architecture Deep Dive**](docs/architecture.md) - Technical implementation details

## 🤝 Contributing

This project follows security-first development practices:
- All code changes require security review
- Infrastructure changes use GitOps workflows  
- Sensitive data never committed to repository

See [CONTRIBUTING.md](CONTRIBUTING.md) for detailed guidelines.

## 📄 License

Apache License 2.0 - See [LICENSE](LICENSE) for details

---

**Built with ❤️ for enterprise security teams who need reliable, scalable threat response automation.**
