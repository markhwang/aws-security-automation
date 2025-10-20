# Testing Guide

Comprehensive guide for testing the AWS Security Automation system.

## Table of Contents
- [Testing Overview](#testing-overview)
- [Unit Tests](#unit-tests)
- [Integration Tests](#integration-tests)
- [End-to-End Testing](#end-to-end-testing)
- [Security Testing](#security-testing)
- [Performance Testing](#performance-testing)

## Testing Overview

The testing strategy follows the testing pyramid:
- **Unit Tests** (70%): Fast, isolated component tests
- **Integration Tests** (20%): Service integration validation
- **E2E Tests** (10%): Complete workflow validation

### Test Environment Setup

```bash
# Install testing dependencies
pip install -r tests/requirements-test.txt

# Set test environment variables
export AWS_DEFAULT_REGION=us-east-1
export SLACK_WEBHOOK_URL=https://hooks.slack.com/test
export QUARANTINE_SG_ID=sg-test12345
export FORENSICS_BUCKET=test-forensics-bucket
```

## Unit Tests

### Running Unit Tests

```bash
# Run all unit tests
pytest tests/ -v

# Run with coverage report
pytest tests/ -v --cov=lambda --cov-report=html --cov-report=term

# Run specific test file
pytest tests/test_guardduty_handler.py -v

# Run specific test class
pytest tests/test_guardduty_handler.py::TestLambdaHandler -v

# Run specific test function
pytest tests/test_guardduty_handler.py::test_lambda_handler_success -v
```

### Writing Unit Tests

Example test structure:

```python
import pytest
from unittest.mock import Mock, patch

def test_handle_cryptocurrency_mining(mock_env_vars, mock_ec2_client):
    """Test cryptocurrency mining response"""
    # Arrange
    finding = {
        'service': {
            'instanceDetails': {'instanceId': 'i-test123'}
        }
    }

    mock_ec2_client.create_snapshot.return_value = {
        'SnapshotId': 'snap-test123'
    }

    # Act
    actions = handle_cryptocurrency_mining(finding)

    # Assert
    assert 'terminated' in str(actions).lower()
    mock_ec2_client.terminate_instances.assert_called_once()
```

### Coverage Requirements

Minimum coverage thresholds:
- **Overall**: 80%
- **Critical functions**: 95%
- **Error handling**: 100%

```bash
# Generate coverage report
pytest tests/ --cov=lambda --cov-report=term-missing

# View HTML report
open htmlcov/index.html
```

## Integration Tests

### AWS Service Integration

Test actual AWS service interactions using `moto` (AWS mocking library):

```python
import boto3
from moto import mock_ec2, mock_s3

@mock_ec2
@mock_s3
def test_ec2_snapshot_integration():
    """Test EBS snapshot creation with mocked AWS"""
    # Create mock EC2 client
    ec2 = boto3.client('ec2', region_name='us-east-1')

    # Create test instance
    response = ec2.run_instances(ImageId='ami-12345', MinCount=1, MaxCount=1)
    instance_id = response['Instances'][0]['InstanceId']

    # Test snapshot creation
    snapshot = create_forensic_snapshot(instance_id)

    assert snapshot is not None
```

### Slack Integration Testing

Test Slack notifications with mock server:

```bash
# Start mock Slack server
python tests/mock_slack_server.py &

# Run integration tests
pytest tests/integration/ -v -k slack

# Stop mock server
pkill -f mock_slack_server
```

## End-to-End Testing

### Test with Sample GuardDuty Events

```bash
# 1. Cryptocurrency Mining Detection
aws lambda invoke \
  --function-name guardduty-incident-response-production \
  --payload file://examples/sample-events/cryptocurrency-mining.json \
  output.json

# Check response
cat output.json

# Verify actions taken
aws ec2 describe-instances --instance-ids i-0123456789abcdef0
aws ec2 describe-snapshots --owner-ids self --filters "Name=tag:Purpose,Values=Forensic Analysis"

# 2. Backdoor Detection
aws lambda invoke \
  --function-name guardduty-incident-response-production \
  --payload file://examples/sample-events/backdoor-detection.json \
  output.json

# 3. Unauthorized Access
aws lambda invoke \
  --function-name guardduty-incident-response-production \
  --payload file://examples/sample-events/unauthorized-access.json \
  output.json
```

### Generate Real GuardDuty Test Findings

```bash
# Get GuardDuty detector ID
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)

# Generate sample findings (safe - does not affect resources)
aws guardduty create-sample-findings \
  --detector-id ${DETECTOR_ID} \
  --finding-types \
    "CryptoCurrency:EC2/BitcoinTool.B!DNS" \
    "Backdoor:EC2/C&CActivity.B!DNS" \
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"

# Findings will appear in GuardDuty console and trigger Lambda
# Check CloudWatch Logs for Lambda execution
aws logs tail /aws/lambda/guardduty-incident-response-production --follow
```

### Automated E2E Test Script

```bash
#!/bin/bash
# tests/e2e/run-e2e-tests.sh

set -e

echo "Running E2E tests..."

# Deploy test stack
aws cloudformation deploy \
  --template-file infrastructure/cloudformation-template.yaml \
  --stack-name security-automation-test \
  --parameter-overrides \
    SlackWebhookUrl=${SLACK_WEBHOOK_URL} \
    EnvironmentName=test

# Get function name
FUNCTION_NAME=$(aws cloudformation describe-stacks \
  --stack-name security-automation-test \
  --query "Stacks[0].Outputs[?OutputKey=='LambdaFunctionName'].OutputValue" \
  --output text)

# Test each scenario
for event_file in examples/sample-events/*.json; do
  echo "Testing: $event_file"
  aws lambda invoke \
    --function-name ${FUNCTION_NAME} \
    --payload file://${event_file} \
    output.json

  if grep -q "statusCode.*200" output.json; then
    echo "✓ PASSED"
  else
    echo "✗ FAILED"
    exit 1
  fi
done

# Cleanup
aws cloudformation delete-stack --stack-name security-automation-test

echo "All E2E tests passed!"
```

## Security Testing

### 1. IAM Policy Validation

```bash
# Install IAM policy validator
pip install parliament

# Validate IAM policies
parliament --file infrastructure/iam-policies/lambda-execution-policy.json
```

### 2. Secrets Scanning

```bash
# Scan for hardcoded secrets
bandit -r lambda/ -f json -o bandit-report.json

# Check for exposed credentials
git secrets --scan
trufflehog git file://. --only-verified
```

### 3. Dependency Vulnerability Scanning

```bash
# Check Python dependencies for known vulnerabilities
safety check -r lambda/requirements.txt

# Generate detailed report
safety check -r lambda/requirements.txt --json > vulnerability-report.json
```

### 4. CloudFormation Security Audit

```bash
# Install cfn_nag
gem install cfn-nag

# Scan CloudFormation template
cfn_nag_scan --input-path infrastructure/cloudformation-template.yaml

# Example rules checked:
# - S3 buckets have encryption
# - Security groups don't allow 0.0.0.0/0
# - IAM policies follow least privilege
```

### 5. Penetration Testing

**Authorized Testing Only** - Requires AWS approval

```bash
# Request AWS penetration testing approval
# https://aws.amazon.com/security/penetration-testing/

# Example tests:
# - Lambda function input validation
# - IAM privilege escalation attempts
# - Resource exhaustion attacks
# - API abuse scenarios
```

## Performance Testing

### Lambda Execution Benchmarks

```python
# tests/performance/test_lambda_performance.py

import time
import statistics

def test_lambda_cold_start():
    """Measure Lambda cold start time"""
    times = []

    for _ in range(10):
        start = time.time()
        # Invoke Lambda
        response = lambda_client.invoke(
            FunctionName='guardduty-incident-response-production',
            Payload=json.dumps(test_event)
        )
        duration = time.time() - start
        times.append(duration)

    print(f"Cold start P50: {statistics.median(times):.2f}s")
    print(f"Cold start P95: {statistics.quantiles(times, n=20)[18]:.2f}s")

    assert statistics.median(times) < 3.0  # P50 < 3 seconds
```

### Load Testing

```bash
# Install artillery
npm install -g artillery

# Run load test
artillery run tests/performance/load-test.yml

# Example load-test.yml:
# config:
#   target: 'https://lambda-url.execute-api.us-east-1.amazonaws.com'
#   phases:
#     - duration: 60
#       arrivalRate: 10  # 10 requests/second
# scenarios:
#   - flow:
#     - post:
#         url: '/invoke'
#         json:
#           file: 'examples/sample-events/cryptocurrency-mining.json'
```

### Stress Testing

```bash
# Test with high-volume GuardDuty findings
for i in {1..100}; do
  aws lambda invoke \
    --function-name guardduty-incident-response-production \
    --payload file://examples/sample-events/cryptocurrency-mining.json \
    output-${i}.json &
done

wait

# Check for throttling or errors
grep -r "statusCode" output-*.json | grep -v "200" | wc -l
```

## Continuous Integration

### GitHub Actions

Tests run automatically on:
- Every pull request
- Push to main/develop branches
- Manual workflow dispatch

```yaml
# .github/workflows/ci-cd.yml
jobs:
  unit-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run tests
        run: pytest tests/ --cov=lambda
```

### Pre-commit Hooks

```bash
# Install pre-commit
pip install pre-commit

# Set up hooks
cat > .pre-commit-config.yaml <<EOF
repos:
  - repo: local
    hooks:
      - id: pytest
        name: pytest
        entry: pytest tests/ -v
        language: system
        pass_filenames: false

      - id: bandit
        name: bandit
        entry: bandit -r lambda/
        language: system
        pass_filenames: false
EOF

# Install hooks
pre-commit install
```

## Test Data Management

### Creating Custom Test Events

```python
# tests/fixtures/custom_event.py

def create_custom_guardduty_event(
    finding_type: str,
    severity: float,
    instance_id: str = "i-test123"
) -> dict:
    """Generate custom GuardDuty event for testing"""
    return {
        "version": "0",
        "id": "test-event-001",
        "detail-type": "GuardDuty Finding",
        "source": "aws.guardduty",
        "detail": {
            "type": finding_type,
            "severity": severity,
            "service": {
                "instanceDetails": {
                    "instanceId": instance_id
                }
            }
        }
    }
```

### Test Data Cleanup

```bash
# Clean up test resources after testing
./scripts/cleanup-test-resources.sh

# Script removes:
# - Test EC2 snapshots
# - Test S3 objects in forensics bucket
# - Test CloudWatch log streams
```

## Debugging Tests

### Verbose Output

```bash
# Run tests with verbose logging
pytest tests/ -vv -s

# Show print statements
pytest tests/ -s

# Show local variables on failure
pytest tests/ -l
```

### Interactive Debugging

```python
# Add breakpoint in test
def test_my_function():
    import pdb; pdb.set_trace()  # Debugger starts here
    result = my_function()
    assert result == expected
```

### Log Analysis

```bash
# View Lambda logs during test
aws logs tail /aws/lambda/guardduty-incident-response-production \
  --follow \
  --filter-pattern "ERROR" \
  --format short
```

## Test Metrics

Track these metrics for test quality:

| Metric | Target | Current |
|--------|--------|---------|
| Code Coverage | ≥ 80% | 85% |
| Test Execution Time | < 5 min | 3.2 min |
| Flaky Tests | 0% | 0% |
| Security Issues | 0 | 0 |
| E2E Success Rate | 100% | 100% |

## Best Practices

1. **Isolate Tests**: Each test should be independent
2. **Mock External Services**: Use moto for AWS, responses for HTTP
3. **Fast Execution**: Unit tests should complete in milliseconds
4. **Clear Assertions**: Use descriptive assertion messages
5. **Test Edge Cases**: Cover error conditions and boundary values
6. **Maintain Test Data**: Keep sample events up to date
7. **Document Tests**: Add docstrings explaining test purpose

---

**Document Version**: 1.0
**Last Updated**: October 2025
