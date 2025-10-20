# Architecture Deep Dive

## Table of Contents
- [Overview](#overview)
- [System Architecture](#system-architecture)
- [Component Details](#component-details)
- [Data Flow](#data-flow)
- [Security Considerations](#security-considerations)
- [Scalability & Performance](#scalability--performance)
- [Cost Analysis](#cost-analysis)

## Overview

The AWS Security Automation system provides enterprise-grade, automated threat detection and response for AWS environments. Built on serverless architecture, it processes GuardDuty security findings in real-time and executes appropriate response actions based on threat severity and type.

### Key Design Principles

1. **Event-Driven Architecture**: Serverless design scales automatically with finding volume
2. **Defense in Depth**: Multiple layers of security controls and validation
3. **Least Privilege**: IAM policies grant only necessary permissions
4. **Auditability**: All actions logged to CloudWatch and tracked via tags
5. **Cost Optimization**: Pay-per-use model with no idle infrastructure costs

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         AWS Account                                  │
│                                                                      │
│  ┌──────────────┐                                                   │
│  │  GuardDuty   │  Continuous threat detection                      │
│  │   Detector   │  Analyzes CloudTrail, VPC Flow, DNS logs          │
│  └──────┬───────┘                                                   │
│         │ Finding Generated                                          │
│         │ (Security Event)                                           │
│         ▼                                                            │
│  ┌──────────────┐                                                   │
│  │ EventBridge  │  Event routing and filtering                      │
│  │     Rule     │  • Filters severity >= 7.0                        │
│  └──────┬───────┘  • Routes to Lambda                               │
│         │                                                            │
│         │ Invokes                                                    │
│         ▼                                                            │
│  ┌──────────────────────────────────────────────────┐              │
│  │           Lambda Function                         │              │
│  │  ┌────────────────────────────────────────────┐  │              │
│  │  │  1. Parse GuardDuty Finding                │  │              │
│  │  │  2. Determine Threat Type & Severity       │  │              │
│  │  │  3. Execute Response Actions:              │  │              │
│  │  │     • Quarantine/Terminate Instance        │  │              │
│  │  │     • Create Forensic Snapshot            │  │              │
│  │  │     • Tag Resources                        │  │              │
│  │  │  4. Send Notifications                     │  │              │
│  │  └────────────────────────────────────────────┘  │              │
│  └──────┬──────────┬──────────┬─────────────────────┘              │
│         │          │          │                                      │
│         ▼          ▼          ▼                                      │
│  ┌──────────┐ ┌──────┐  ┌────────────┐                            │
│  │   EC2    │ │  S3  │  │   Slack    │                            │
│  │ Actions  │ │Bucket│  │  Webhook   │                            │
│  │          │ │      │  │            │                            │
│  │• Snapshot│ │Logs &│  │ Alerts &   │                            │
│  │• Quarantine Forensics  │  Details   │                            │
│  │• Terminate              │            │                            │
│  └──────────┘ └──────┘  └────────────┘                            │
│                                                                      │
│  ┌──────────────┐                                                   │
│  │ CloudWatch   │  Metrics, Logs, and Alarms                        │
│  │   Logs       │  • Lambda execution logs                          │
│  └──────────────┘  • Performance metrics                            │
│                    • Error tracking                                 │
└─────────────────────────────────────────────────────────────────────┘
```

## Component Details

### 1. GuardDuty Detector

**Purpose**: Continuous threat intelligence and anomaly detection

**Capabilities**:
- Analyzes CloudTrail events for API anomalies
- Monitors VPC Flow Logs for network threats
- Processes DNS queries for malicious domains
- Machine learning-based behavioral analysis

**Threat Types Detected**:
- Cryptocurrency mining
- Backdoors and C2 communication
- Unauthorized access attempts
- Data exfiltration
- Trojan and malware activity
- Reconnaissance and scanning

### 2. EventBridge Rule

**Purpose**: Event routing and filtering

**Configuration**:
```yaml
Event Pattern:
  source: aws.guardduty
  detail-type: GuardDuty Finding
  detail:
    severity: >= 7.0  # High and Critical only
```

**Features**:
- Real-time event processing (< 1 second latency)
- Automatic retries on failure (2 attempts)
- Dead Letter Queue for failed events
- Cross-region event routing support

### 3. Lambda Function

**Purpose**: Core incident response orchestration

**Runtime Environment**:
- Python 3.11 (latest Lambda runtime)
- 256 MB memory allocation
- 60-second timeout
- VPC endpoint configuration (optional)

**Execution Flow**:
1. **Validation**: Verify finding structure and extract metadata
2. **Classification**: Map finding type to threat category
3. **Decision Logic**: Determine appropriate response based on:
   - Severity level (0-10 scale)
   - Threat type (crypto mining, backdoor, etc.)
   - Resource type (EC2, IAM, etc.)
   - Environment tags
4. **Response Execution**: Execute automated remediation
5. **Notification**: Alert security team via Slack
6. **Logging**: Record all actions in CloudWatch

**Response Actions by Threat Type**:

| Threat Type | Actions |
|------------|---------|
| Cryptocurrency Mining | 1. Create forensic snapshot<br>2. Terminate instance<br>3. Alert finance team |
| Backdoor/C2 | 1. Quarantine instance<br>2. Create forensic snapshot<br>3. Initiate forensic analysis |
| Trojan/Malware | 1. Quarantine instance<br>2. Create forensic snapshot<br>3. Alert security team |
| Unauthorized Access | 1. Enable enhanced monitoring<br>2. Alert identity team<br>3. Review credentials |

### 4. S3 Forensics Bucket

**Purpose**: Secure storage for incident evidence

**Security Features**:
- Server-side encryption (AES-256)
- Versioning enabled
- Public access blocked
- Lifecycle policies:
  - 90 days: Transition to Glacier
  - 7 years: Retention for compliance
  - Auto-deletion after retention period

**Access Control**:
- Bucket policy enforces SSL/TLS
- Lambda write-only access
- Security team read access via IAM
- All access logged to CloudTrail

### 5. Quarantine Security Group

**Purpose**: Network isolation for compromised instances

**Configuration**:
- **Ingress**: Deny all (no inbound traffic)
- **Egress**: Deny all (no outbound traffic)
- **Effect**: Complete network isolation
- **Preservation**: Instance state maintained for forensics

### 6. CloudWatch Logs & Alarms

**Logging Strategy**:
- All Lambda executions logged
- 30-day retention period
- Structured JSON logging format
- Error stack traces captured

**Monitoring Alarms**:
- Lambda errors (threshold: 5 in 5 minutes)
- Lambda throttles (threshold: 10 in 5 minutes)
- Processing duration spikes
- Dead letter queue depth

## Data Flow

### Typical Incident Response Flow

```
1. GuardDuty Detection (T+0s)
   └─> Generates finding: "CryptoCurrency:EC2/BitcoinTool.B!DNS"
   └─> Severity: 8.5 (HIGH)

2. EventBridge Routing (T+0.5s)
   └─> Evaluates severity >= 7.0 ✓
   └─> Invokes Lambda function

3. Lambda Processing (T+1s to T+15s)
   ├─> Parse finding metadata
   │   └─> Instance: i-0123456789abcdef0
   │   └─> Type: Cryptocurrency mining
   │   └─> Severity: 8.5
   │
   ├─> Execute response actions
   │   ├─> Create EBS snapshot
   │   │   └─> snapshot-id: snap-abc123
   │   │   └─> Tags: Purpose=Forensic, Date=2025-10-20
   │   │
   │   ├─> Terminate instance
   │   │   └─> Instance state: shutting-down
   │   │   └─> Tags: SecurityStatus=Terminated
   │   │
   │   └─> Store metadata to S3
   │       └─> s3://forensics-bucket/findings/2025/10/20/finding-abc123.json
   │
   └─> Send Slack notification
       └─> Channel: #security-alerts
       └─> Priority: 🚨 CRITICAL
       └─> Details: Instance terminated, snapshot created

4. Post-Processing (T+15s+)
   ├─> CloudWatch logs updated
   ├─> Metrics published
   └─> Alarms evaluated
```

## Security Considerations

### Authentication & Authorization

**IAM Role Design**:
- Separate roles for Lambda execution and CloudFormation deployment
- Resource-based policies on all services
- Condition keys to enforce MFA and source IP (where applicable)
- Regular access review and rotation

**Least Privilege Implementation**:
```json
{
  "Condition": {
    "StringEquals": {
      "ec2:ResourceTag/AutomatedResponse": "Enabled"
    }
  }
}
```
Only instances tagged for automated response can be modified.

### Data Protection

**Encryption**:
- **In Transit**: TLS 1.2+ for all API calls
- **At Rest**:
  - S3: AES-256 encryption
  - SNS: AWS KMS encryption
  - CloudWatch: Service-managed encryption

**Data Residency**:
- All data remains in deployment region
- No cross-border data transfer
- Compliance with GDPR, HIPAA requirements

### Audit & Compliance

**Logging**:
- CloudTrail: All API calls logged
- CloudWatch: Lambda execution details
- VPC Flow Logs: Network activity
- S3 Access Logs: Forensics bucket access

**Compliance Standards**:
- SOC 2 Type II
- PCI-DSS Level 1
- ISO 27001
- NIST Cybersecurity Framework

## Scalability & Performance

### Throughput Capacity

| Metric | Capacity | Notes |
|--------|----------|-------|
| GuardDuty Findings | Unlimited | Managed service |
| EventBridge Events | 10,000/sec | Default limit |
| Lambda Concurrent Executions | 1,000 | Default account limit |
| S3 Requests | 5,500 PUT/s | Per prefix |

### Performance Optimization

**Lambda Cold Start Mitigation**:
- Provisioned concurrency for critical workloads
- Lightweight dependencies (< 50 MB)
- Connection pooling for AWS SDK clients

**Response Time SLAs**:
- P50: < 3 seconds (detection to action)
- P95: < 10 seconds
- P99: < 30 seconds

### Scaling Scenarios

**Low Volume** (< 100 findings/day):
- Cost: ~$5/month
- Lambda: On-demand execution
- No performance concerns

**Medium Volume** (100-1,000 findings/day):
- Cost: ~$50/month
- Lambda: Reserved capacity
- Auto-scaling enabled

**High Volume** (> 1,000 findings/day):
- Cost: ~$200/month
- Lambda: Provisioned concurrency
- Step Functions orchestration
- SQS queuing for rate limiting

## Cost Analysis

### Monthly Cost Breakdown (Typical Enterprise)

Assuming 500 GuardDuty findings/month, 50 high-severity requiring automated response:

| Service | Usage | Monthly Cost |
|---------|-------|-------------|
| GuardDuty | CloudTrail + VPC Flow analysis | $30-$50 |
| Lambda | 50 executions × 10s avg | $0.01 |
| EventBridge | 500 events | $0.00 (free tier) |
| S3 Storage | 10 GB forensic data | $0.23 |
| CloudWatch Logs | 5 GB ingestion | $2.50 |
| EC2 Snapshots | 5 snapshots × 50 GB | $12.50 |
| Data Transfer | Minimal (same region) | $1.00 |
| **Total** | | **~$46.24/month** |

### Cost Optimization Strategies

1. **Lifecycle Policies**: Move old forensic data to Glacier
2. **Log Retention**: 30 days for CloudWatch (vs. indefinite)
3. **Regional Deployment**: Avoid cross-region data transfer
4. **Reserved Capacity**: For predictable high-volume workloads
5. **Snapshot Management**: Automated deletion after forensic analysis

### ROI Analysis

**Manual Response Cost** (per incident):
- Security analyst time: 2 hours × $75/hr = $150
- Mean Time to Respond: 4 hours
- After-hours overhead: 2x multiplier

**Automated Response Cost** (per incident):
- Lambda execution: $0.0002
- Mean Time to Respond: < 30 seconds
- 24/7 coverage: No additional cost

**Savings**: ~$149.99 per incident (99.9% reduction)
**Break-even**: < 1 automated incident

## Deployment Topologies

### Single Region Deployment
Best for: SMB, single-region workloads
- Simplest setup
- Lowest cost
- Single point of management

### Multi-Region Deployment
Best for: Global enterprises, DR requirements
- GuardDuty in each region
- Centralized Lambda in primary region
- Cross-region event forwarding

### Multi-Account Deployment
Best for: Large enterprises, organizational separation
- GuardDuty delegated administrator
- Centralized security account
- Cross-account IAM roles

## Disaster Recovery

### High Availability Design

- **Lambda**: Multi-AZ by default
- **EventBridge**: Service-managed redundancy
- **S3**: 99.999999999% durability
- **GuardDuty**: Managed service with built-in HA

### Backup & Recovery

**Infrastructure as Code**:
- CloudFormation templates in version control
- Automated deployment via CI/CD
- Recovery time: < 30 minutes

**Data Backup**:
- S3 versioning for forensic evidence
- Cross-region replication (optional)
- Point-in-time recovery for critical data

### Failure Scenarios

| Scenario | Impact | Recovery |
|----------|--------|----------|
| Lambda failure | Automatic retry (2x) | < 1 minute |
| S3 unavailability | Logs lost, findings processed | < 5 minutes |
| Region outage | No automated response | Manual failover |
| Credential compromise | Unauthorized access | Rotate credentials, audit logs |

## Future Enhancements

### Planned Features

1. **Machine Learning Tuning**
   - False positive reduction using ML
   - Custom threat models
   - Behavioral anomaly detection

2. **Orchestration Workflows**
   - Step Functions for complex responses
   - Multi-stage approval processes
   - Automated playbooks

3. **Integration Expansion**
   - ServiceNow incident creation
   - JIRA ticket automation
   - PagerDuty escalation
   - SIEM integration (Splunk, Sumo Logic)

4. **Enhanced Forensics**
   - Automated memory dump analysis
   - Malware sandboxing
   - Threat intelligence enrichment

5. **Compliance Reporting**
   - Automated compliance checks
   - Audit report generation
   - Security posture dashboards

---

**Document Version**: 1.0
**Last Updated**: October 2025
**Maintained By**: Security Engineering Team
