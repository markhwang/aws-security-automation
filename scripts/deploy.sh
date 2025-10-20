#!/bin/bash
#
# AWS Security Automation Deployment Script
#
# This script automates the deployment of the GuardDuty incident response system
# including Lambda function packaging, CloudFormation stack deployment, and validation.
#
# Usage: ./scripts/deploy.sh --environment production --region us-east-1
#

set -e  # Exit on error
set -u  # Exit on undefined variable

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Default values
ENVIRONMENT="production"
REGION="us-east-1"
STACK_NAME="security-automation"
SKIP_TESTS=false

# Function to print colored messages
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Function to display usage
usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Deploy AWS Security Automation stack

OPTIONS:
    -e, --environment ENV    Environment name (production|staging|development) [default: production]
    -r, --region REGION      AWS region [default: us-east-1]
    -s, --stack-name NAME    CloudFormation stack name [default: security-automation]
    --skip-tests             Skip running tests before deployment
    -h, --help               Show this help message

ENVIRONMENT VARIABLES:
    SLACK_WEBHOOK_URL        Required: Slack webhook URL for notifications
    AWS_ACCESS_KEY_ID        AWS credentials (or use aws configure)
    AWS_SECRET_ACCESS_KEY    AWS credentials (or use aws configure)

EXAMPLES:
    # Deploy to production in us-east-1
    ./scripts/deploy.sh --environment production --region us-east-1

    # Deploy to staging with custom stack name
    ./scripts/deploy.sh -e staging -s security-automation-staging

    # Deploy without running tests
    ./scripts/deploy.sh --skip-tests

EOF
    exit 1
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -e|--environment)
            ENVIRONMENT="$2"
            shift 2
            ;;
        -r|--region)
            REGION="$2"
            shift 2
            ;;
        -s|--stack-name)
            STACK_NAME="$2"
            shift 2
            ;;
        --skip-tests)
            SKIP_TESTS=true
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            log_error "Unknown option: $1"
            usage
            ;;
    esac
done

# Validate environment
if [[ ! "$ENVIRONMENT" =~ ^(production|staging|development)$ ]]; then
    log_error "Invalid environment: $ENVIRONMENT"
    log_error "Must be one of: production, staging, development"
    exit 1
fi

# Check prerequisites
log_info "Checking prerequisites..."

# Check AWS CLI
if ! command -v aws &> /dev/null; then
    log_error "AWS CLI not found. Please install: https://aws.amazon.com/cli/"
    exit 1
fi

# Check Python
if ! command -v python3 &> /dev/null; then
    log_error "Python 3 not found. Please install Python 3.11+"
    exit 1
fi

# Check Slack webhook URL
if [[ -z "${SLACK_WEBHOOK_URL:-}" ]]; then
    log_error "SLACK_WEBHOOK_URL environment variable not set"
    log_error "Set it with: export SLACK_WEBHOOK_URL='https://hooks.slack.com/services/...'"
    exit 1
fi

# Verify AWS credentials
log_info "Verifying AWS credentials..."
if ! aws sts get-caller-identity --region "$REGION" &> /dev/null; then
    log_error "AWS credentials not configured or invalid"
    log_error "Configure with: aws configure"
    exit 1
fi

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
log_info "Deploying to AWS Account: $ACCOUNT_ID"
log_info "Region: $REGION"
log_info "Environment: $ENVIRONMENT"
log_info "Stack Name: ${STACK_NAME}-${ENVIRONMENT}"

# Run tests unless skipped
if [[ "$SKIP_TESTS" == false ]]; then
    log_info "Running tests..."

    if command -v pytest &> /dev/null; then
        if ! pytest tests/ -v --tb=short; then
            log_error "Tests failed. Fix errors before deploying."
            log_error "Use --skip-tests to deploy anyway (not recommended)"
            exit 1
        fi
        log_info "All tests passed!"
    else
        log_warn "pytest not found. Skipping tests."
    fi
else
    log_warn "Skipping tests as requested"
fi

# Package Lambda function
log_info "Packaging Lambda function..."

PACKAGE_DIR="lambda/package"
ZIP_FILE="lambda-deployment.zip"

# Clean up old package
rm -rf "$PACKAGE_DIR"
rm -f "$ZIP_FILE"

# Create package directory
mkdir -p "$PACKAGE_DIR"

# Install dependencies
log_info "Installing Lambda dependencies..."
pip install -r lambda/requirements.txt -t "$PACKAGE_DIR" --quiet

# Copy Lambda function code
cp lambda/guardduty_handler.py "$PACKAGE_DIR/"

# Create ZIP archive
log_info "Creating deployment package..."
cd "$PACKAGE_DIR"
zip -r "../../$ZIP_FILE" . > /dev/null
cd ../..

log_info "Lambda package created: $ZIP_FILE ($(du -h $ZIP_FILE | cut -f1))"

# Deploy CloudFormation stack
log_info "Deploying CloudFormation stack..."

aws cloudformation deploy \
    --template-file infrastructure/cloudformation-template.yaml \
    --stack-name "${STACK_NAME}-${ENVIRONMENT}" \
    --parameter-overrides \
        SlackWebhookUrl="${SLACK_WEBHOOK_URL}" \
        EnvironmentName="${ENVIRONMENT}" \
    --capabilities CAPABILITY_NAMED_IAM \
    --region "$REGION" \
    --no-fail-on-empty-changeset

if [[ $? -eq 0 ]]; then
    log_info "CloudFormation stack deployed successfully"
else
    log_error "CloudFormation deployment failed"
    exit 1
fi

# Update Lambda function code
log_info "Updating Lambda function code..."

FUNCTION_NAME=$(aws cloudformation describe-stacks \
    --stack-name "${STACK_NAME}-${ENVIRONMENT}" \
    --query "Stacks[0].Outputs[?OutputKey=='LambdaFunctionName'].OutputValue" \
    --output text \
    --region "$REGION")

if [[ -z "$FUNCTION_NAME" ]]; then
    log_error "Could not retrieve Lambda function name from stack outputs"
    exit 1
fi

aws lambda update-function-code \
    --function-name "$FUNCTION_NAME" \
    --zip-file fileb://$ZIP_FILE \
    --region "$REGION" \
    > /dev/null

log_info "Lambda function updated: $FUNCTION_NAME"

# Wait for Lambda update to complete
log_info "Waiting for Lambda update to complete..."
aws lambda wait function-updated \
    --function-name "$FUNCTION_NAME" \
    --region "$REGION"

# Get stack outputs
log_info "Retrieving stack outputs..."

FORENSICS_BUCKET=$(aws cloudformation describe-stacks \
    --stack-name "${STACK_NAME}-${ENVIRONMENT}" \
    --query "Stacks[0].Outputs[?OutputKey=='ForensicsBucketName'].OutputValue" \
    --output text \
    --region "$REGION")

QUARANTINE_SG=$(aws cloudformation describe-stacks \
    --stack-name "${STACK_NAME}-${ENVIRONMENT}" \
    --query "Stacks[0].Outputs[?OutputKey=='QuarantineSecurityGroupId'].OutputValue" \
    --output text \
    --region "$REGION")

# Validation
log_info "Running post-deployment validation..."

# Test Lambda function
log_info "Testing Lambda function..."
if aws lambda invoke \
    --function-name "$FUNCTION_NAME" \
    --payload file://examples/sample-events/cryptocurrency-mining.json \
    --region "$REGION" \
    test-output.json > /dev/null 2>&1; then
    log_info "Lambda function test: PASSED"
    rm -f test-output.json
else
    log_warn "Lambda function test: FAILED (check CloudWatch logs)"
fi

# Clean up
log_info "Cleaning up temporary files..."
rm -rf "$PACKAGE_DIR"
rm -f "$ZIP_FILE"

# Print deployment summary
cat << EOF

${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}
${GREEN}                  Deployment Successful! 🎉                      ${NC}
${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}

${YELLOW}Stack Details:${NC}
  Stack Name:       ${STACK_NAME}-${ENVIRONMENT}
  Region:           $REGION
  Account ID:       $ACCOUNT_ID

${YELLOW}Resources Created:${NC}
  Lambda Function:  $FUNCTION_NAME
  Forensics Bucket: $FORENSICS_BUCKET
  Quarantine SG:    $QUARANTINE_SG

${YELLOW}Next Steps:${NC}
  1. Tag EC2 instances for automated response:
     ${GREEN}aws ec2 create-tags --resources i-xxxxx --tags Key=AutomatedResponse,Value=Enabled${NC}

  2. View CloudWatch Logs:
     ${GREEN}aws logs tail /aws/lambda/$FUNCTION_NAME --follow${NC}

  3. Generate test GuardDuty findings:
     ${GREEN}./scripts/generate-test-findings.sh${NC}

  4. Monitor the system:
     ${GREEN}https://console.aws.amazon.com/cloudwatch/home?region=$REGION${NC}

${YELLOW}Documentation:${NC}
  Setup Guide:      docs/setup-guide.md
  Architecture:     docs/architecture.md
  Testing Guide:    docs/testing-guide.md

${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}

EOF

log_info "Deployment complete!"
