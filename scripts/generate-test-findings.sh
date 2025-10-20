#!/bin/bash
#
# Generate Test GuardDuty Findings
#
# This script generates sample GuardDuty findings for testing the automated
# incident response system. The findings are safe and do not affect actual resources.
#
# Usage: ./scripts/generate-test-findings.sh [--region us-east-1]
#

set -e

# Default values
REGION="${AWS_DEFAULT_REGION:-us-east-1}"

# Color output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --region)
            REGION="$2"
            shift 2
            ;;
        -h|--help)
            cat << EOF
Usage: $0 [OPTIONS]

Generate sample GuardDuty findings for testing

OPTIONS:
    --region REGION    AWS region [default: us-east-1]
    -h, --help         Show this help message

EXAMPLES:
    ./scripts/generate-test-findings.sh
    ./scripts/generate-test-findings.sh --region eu-west-1
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

log_info "Generating test GuardDuty findings in region: $REGION"

# Get GuardDuty detector ID
log_info "Finding GuardDuty detector..."
DETECTOR_ID=$(aws guardduty list-detectors \
    --region "$REGION" \
    --query 'DetectorIds[0]' \
    --output text)

if [[ -z "$DETECTOR_ID" ]] || [[ "$DETECTOR_ID" == "None" ]]; then
    log_warn "No GuardDuty detector found in $REGION"
    log_warn "Enabling GuardDuty..."

    DETECTOR_ID=$(aws guardduty create-detector \
        --enable \
        --region "$REGION" \
        --query 'DetectorId' \
        --output text)

    log_info "GuardDuty detector created: $DETECTOR_ID"
else
    log_info "Using GuardDuty detector: $DETECTOR_ID"
fi

# Generate sample findings
log_info "Generating sample findings..."

FINDING_TYPES=(
    "CryptoCurrency:EC2/BitcoinTool.B!DNS"
    "Backdoor:EC2/C&CActivity.B!DNS"
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"
    "Trojan:EC2/DNSDataExfiltration"
    "Recon:EC2/PortProbeUnprotectedPort"
)

for finding_type in "${FINDING_TYPES[@]}"; do
    log_info "Generating: $finding_type"

    aws guardduty create-sample-findings \
        --detector-id "$DETECTOR_ID" \
        --finding-types "$finding_type" \
        --region "$REGION"
done

log_info "Sample findings generated successfully!"
log_info ""
log_info "View findings at:"
log_info "https://console.aws.amazon.com/guardduty/home?region=${REGION}#/findings"
log_info ""
log_info "Check Lambda execution logs:"
log_info "aws logs tail /aws/lambda/guardduty-incident-response-production --follow --region ${REGION}"
