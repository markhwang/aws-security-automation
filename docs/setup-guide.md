# Setup & Deployment Guide

Complete guide for deploying the AWS Security Automation system from scratch.

## Table of Contents
- [Prerequisites](#prerequisites)
- [Initial Setup](#initial-setup)
- [Deployment Steps](#deployment-steps)
- [Configuration](#configuration)
- [Validation](#validation)
- [Troubleshooting](#troubleshooting)

## Prerequisites

### Required Tools
- **AWS CLI** v2.x or higher
  ```bash
  aws --version
  # aws-cli/2.13.0 or higher
  ```

- **Python** 3.11+
  ```bash
  python3 --version
  # Python 3.11.0 or higher
  ```

- **Git** for version control
  ```bash
  git --version
  ```

### AWS Account Requirements

1. **GuardDuty Enabled**
   ```bash
   aws guardduty list-detectors --region us-east-1
   # Should return a detector ID
   ```

2. **IAM Permissions**
   - CloudFormation management
   - Lambda function deployment
   - EC2 and S3 resource creation
   - See `infrastructure/iam-policies/deployment-policy.json`

3. **Service Quotas** (defaults are sufficient for most deployments)
   - Lambda concurrent executions: 1,000
   - EventBridge PutEvents: 10,000/second
   - S3 buckets: 100

### Third-Party Services

1. **Slack Workspace** (for notifications)
   - Create incoming webhook: https://api.slack.com/messaging/webhooks
   - Note the webhook URL (starts with `https://hooks.slack.com/services/`)

## Initial Setup

### 1. Clone Repository
```bash
git clone https://github.com/YOUR_USERNAME/aws-security-automation.git
cd aws-security-automation
```

### 2. Install Python Dependencies
```bash
# Install Lambda dependencies
cd lambda
pip install -r requirements.txt -t .
cd ..

# Install testing dependencies (optional)
pip install -r tests/requirements-test.txt
```

### 3. Configure AWS Credentials
```bash
# Option 1: Environment variables
export AWS_ACCESS_KEY_ID="your-access-key"
export AWS_SECRET_ACCESS_KEY="your-secret-key"
export AWS_DEFAULT_REGION="us-east-1"

# Option 2: AWS CLI configure
aws configure
```

### 4. Set Environment Variables
```bash
# Required
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

# Optional
export ENVIRONMENT_NAME="production"  # or "development", "staging"
export AWS_REGION="us-east-1"
```

## Deployment Steps

### Option 1: Automated Deployment (Recommended)

Use the deployment script for a streamlined setup:

```bash
# Make script executable
chmod +x scripts/deploy.sh

# Run deployment
./scripts/deploy.sh --environment production --region us-east-1
```

The script will:
1. Validate prerequisites
2. Package Lambda function
3. Deploy CloudFormation stack
4. Configure EventBridge rules
5. Run validation tests

### Option 2: Manual Deployment

#### Step 1: Create S3 Bucket for CloudFormation
```bash
aws s3 mb s3://security-automation-cfn-$(aws sts get-caller-identity --query Account --output text) \
  --region us-east-1
```

#### Step 2: Package Lambda Function
```bash
cd lambda
mkdir -p package
pip install -r requirements.txt -t package/
cp guardduty_handler.py package/
cd package
zip -r ../../lambda-deployment.zip .
cd ../..
```

#### Step 3: Deploy CloudFormation Stack
```bash
aws cloudformation deploy \
  --template-file infrastructure/cloudformation-template.yaml \
  --stack-name security-automation \
  --parameter-overrides \
    SlackWebhookUrl=${SLACK_WEBHOOK_URL} \
    EnvironmentName=production \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```

#### Step 4: Upload Lambda Code
```bash
# Get Lambda function name from stack outputs
FUNCTION_NAME=$(aws cloudformation describe-stacks \
  --stack-name security-automation \
  --query "Stacks[0].Outputs[?OutputKey=='LambdaFunctionName'].OutputValue" \
  --output text)

# Update function code
aws lambda update-function-code \
  --function-name ${FUNCTION_NAME} \
  --zip-file fileb://lambda-deployment.zip \
  --region us-east-1
```

#### Step 5: Configure EC2 Instance Tags (Optional)
```bash
# Tag instances that should have automated response
aws ec2 create-tags \
  --resources i-0123456789abcdef0 \
  --tags Key=AutomatedResponse,Value=Enabled
```

## Configuration

### Environment Variables

The Lambda function uses these environment variables (set via CloudFormation):

| Variable | Description | Required | Example |
|----------|-------------|----------|---------|
| `SLACK_WEBHOOK_URL` | Slack webhook for notifications | Yes | `https://hooks.slack.com/...` |
| `QUARANTINE_SG_ID` | Security group for quarantine | Yes | `sg-12345678` |
| `FORENSICS_BUCKET` | S3 bucket for evidence | Yes | `security-forensics-123456789012` |
| `ENVIRONMENT` | Deployment environment | No | `production` |
| `HIGH_SEVERITY_THRESHOLD` | Severity threshold (1-10) | No | `7.0` |

### EventBridge Rule Customization

To modify the severity threshold:

```bash
# Edit the CloudFormation template
vim infrastructure/cloudformation-template.yaml

# Find the EventPattern section and modify:
detail:
  severity:
    - numeric:
        - '>='
        - 7.0  # Change this value (1.0 - 10.0)
```

### Slack Notification Customization

Edit `lambda/guardduty_handler.py` to customize the Slack message format:

```python
def send_slack_notification(finding: Dict, actions: List[str]) -> bool:
    # Customize message format here
    slack_message = {
        "text": f"{priority} Security Finding Detected",
        # ... modify as needed
    }
```

## Validation

### 1. Verify Stack Deployment
```bash
aws cloudformation describe-stacks \
  --stack-name security-automation \
  --query "Stacks[0].StackStatus"
# Should output: "CREATE_COMPLETE" or "UPDATE_COMPLETE"
```

### 2. Test Lambda Function
```bash
# Send test event
aws lambda invoke \
  --function-name $(aws cloudformation describe-stacks \
    --stack-name security-automation \
    --query "Stacks[0].Outputs[?OutputKey=='LambdaFunctionName'].OutputValue" \
    --output text) \
  --payload file://examples/sample-events/cryptocurrency-mining.json \
  response.json

# Check response
cat response.json
```

### 3. Verify EventBridge Rule
```bash
aws events describe-rule \
  --name guardduty-findings-production \
  --region us-east-1
```

### 4. Check CloudWatch Logs
```bash
aws logs tail /aws/lambda/guardduty-incident-response-production \
  --follow \
  --region us-east-1
```

### 5. Validate GuardDuty Integration
```bash
# Generate test finding (safe - does not affect resources)
aws guardduty create-sample-findings \
  --detector-id $(aws guardduty list-detectors --query 'DetectorIds[0]' --output text) \
  --finding-types "CryptoCurrency:EC2/BitcoinTool.B!DNS"
```

## Troubleshooting

### Common Issues

#### 1. Lambda Function Not Triggered

**Symptom**: No Lambda executions in CloudWatch Logs

**Diagnosis**:
```bash
# Check EventBridge rule status
aws events describe-rule --name guardduty-findings-production

# Check Lambda permissions
aws lambda get-policy --function-name guardduty-incident-response-production
```

**Solution**:
- Verify EventBridge rule is ENABLED
- Ensure Lambda has invoke permission from EventBridge
- Check severity threshold matches finding severity

#### 2. Permission Denied Errors

**Symptom**: Lambda logs show "AccessDeniedException"

**Diagnosis**:
```bash
# Check Lambda execution role
aws iam get-role --role-name GuardDutyResponseLambdaRole-us-east-1
```

**Solution**:
- Verify IAM role has required policies attached
- Check EC2 instances have `AutomatedResponse=Enabled` tag
- Review resource-based policies

#### 3. Slack Notifications Not Sent

**Symptom**: No Slack messages received

**Diagnosis**:
```bash
# Check environment variable
aws lambda get-function-configuration \
  --function-name guardduty-incident-response-production \
  --query 'Environment.Variables'
```

**Solution**:
- Verify `SLACK_WEBHOOK_URL` is correctly set
- Test webhook URL manually:
  ```bash
  curl -X POST ${SLACK_WEBHOOK_URL} \
    -H 'Content-Type: application/json' \
    -d '{"text":"Test message"}'
  ```
- Check CloudWatch logs for HTTP errors

#### 4. Forensic Snapshot Creation Failed

**Symptom**: Snapshot creation errors in logs

**Diagnosis**:
```bash
# Check S3 bucket existence
aws s3 ls | grep forensics

# Verify snapshot permissions
aws ec2 describe-snapshots --owner-ids self
```

**Solution**:
- Ensure forensics S3 bucket exists
- Verify Lambda role has `ec2:CreateSnapshot` permission
- Check EBS volume is in same region as Lambda

#### 5. High Lambda Error Rate

**Symptom**: CloudWatch alarm triggered for errors

**Diagnosis**:
```bash
# View recent errors
aws logs filter-log-events \
  --log-group-name /aws/lambda/guardduty-incident-response-production \
  --filter-pattern "ERROR" \
  --max-items 10
```

**Solution**:
- Review error logs for specific issues
- Verify all environment variables are set
- Check service quotas and limits
- Consider increasing Lambda timeout or memory

### Debug Mode

Enable verbose logging:

```python
# In lambda/guardduty_handler.py
logger.setLevel(logging.DEBUG)  # Change from INFO to DEBUG
```

Redeploy Lambda after making changes:
```bash
./scripts/deploy.sh --environment production
```

## Rollback Procedure

If deployment fails or issues arise:

```bash
# Option 1: Rollback CloudFormation stack
aws cloudformation rollback-stack --stack-name security-automation

# Option 2: Delete and redeploy
aws cloudformation delete-stack --stack-name security-automation
# Wait for deletion to complete
aws cloudformation wait stack-delete-complete --stack-name security-automation
# Then redeploy using deployment steps above
```

## Next Steps

After successful deployment:

1. **Configure Monitoring**: Set up CloudWatch dashboards
2. **Test Responses**: Use sample events to validate automation
3. **Fine-Tune Rules**: Adjust severity thresholds based on environment
4. **Enable Additional Regions**: Deploy to other AWS regions if needed
5. **Review Documentation**: Read [Testing Guide](testing-guide.md) and [Architecture](architecture.md)

## Support

For issues or questions:
- **GitHub Issues**: https://github.com/YOUR_USERNAME/aws-security-automation/issues
- **Documentation**: See `docs/` directory
- **AWS Support**: For AWS service-specific issues

---

**Document Version**: 1.0
**Last Updated**: October 2025
